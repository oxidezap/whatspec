//! Whether the official client always puts a variable key on the wire.
//!
//! `variablesShape` says what type each variable has. It said nothing about
//! presence, and a persisted operation's compiled tree references its variables
//! unconditionally: omitting one the client never omits is a validation failure
//! the server answers with a bare `400`. The evidence is in the same expression
//! the shape pass already walks - WA Web's own call site - so this reads it
//! there instead of leaving a consumer to guess from a field name.
//!
//! Structural over the `oxc` AST: presence turns on the *form* of the value
//! expression (`x === !0` cannot evaluate to `undefined`, `t.x` can), and a scan
//! that cannot tell a comparison from a property read cannot answer the question
//! at all.
//!
//! The unit is the key as `JSON.stringify` leaves it. WA serializes the
//! variables object, and serialization drops a key whose value is `undefined`,
//! so "the key is written" and "the key reaches the server" are one question
//! asked of the value.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, AssignmentExpression, AssignmentOperator, BinaryOperator,
    CallExpression, Expression, LogicalOperator, ObjectExpression, ObjectPropertyKind, PropertyKey,
    UnaryOperator, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use wa_ir::{VariablePresence, VariablePresenceNode};

use crate::PresenceDiagnostics;

/// How far an expression is converted and how far a binding chain is followed.
/// Deep enough for the chains WA's minifier produces (`d` → the object literal,
/// `c` → `u !== "INVITE"` → the ternary behind `u`) and finite in the presence of
/// a self-referential binding (`var e = e || {}`).
const MAX_DEPTH: usize = 12;

/// How many times a body that runs more than once is read again before the pass
/// gives up on its bindings settling. Every loop in the pinned bundles settles
/// on the first reading back; the bound is what keeps a body whose values keep
/// moving from being read forever.
const MAX_PASSES: usize = 6;

/// Join two values one call can see, keeping the arms distinct: a loop body
/// read again joins what it wrote with what it wrote last time, and nesting
/// those would grow a value that never settles without saying anything new.
fn either(before: Value, after: Value) -> Value {
    if contains_arm(&before, &after) {
        return before;
    }
    if contains_arm(&after, &before) {
        return after;
    }
    Value::Either(Box::new(before), Box::new(after))
}

/// Whether a value is already one of the values an `Either` tree can take.
fn contains_arm(value: &Value, arm: &Value) -> bool {
    if value == arm {
        return true;
    }
    match value {
        Value::Either(a, b) => contains_arm(a, arm) || contains_arm(b, arm),
        _ => false,
    }
}

/// A value expression, kept only as far as presence depends on it.
///
/// Owned rather than borrowed because oxc's visitor hands out node references
/// that do not outlive the callback, and the classification has to survive until
/// the binding it names is resolved. Every arm is a fact about evaluation rather
/// than about syntax: whether the expression can be `undefined`, and what keys it
/// carries if it is an object.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    /// No evaluation yields `undefined`: a literal, a comparison, a coercion, a
    /// function, a `new`.
    Defined,
    /// Can yield `undefined`: a property read, an optional chain, `void x`, a
    /// binding this module does not write.
    MaybeUndefined,
    /// A form this pass does not judge - a call's return value, an `await`.
    Unjudged,
    /// Defined, truthy, and still not a key on the wire: `JSON.stringify` drops
    /// a property whose value is a function or a class. Kept apart from
    /// `MaybeUndefined` because the difference decides `a || b` - a function on
    /// the left IS the value, where an undefined one hands over to `b`.
    Dropped,
    /// A value that is defined AND truthy: the literals `!0`, `1`, `"x"`. Held
    /// apart from [`Value::Defined`] because `x || y` is `x` only when `x` is
    /// truthy, and `x === !0` is defined while being `false` half the time.
    Truthy,
    /// An accessor with no getter: reading it gives `undefined`, so it is no key
    /// on the wire, and writing to it - `v.a = 1`, `v.a++` - runs the setter and
    /// leaves it reading `undefined` still. Held apart from both `MaybeUndefined`
    /// (a data property that a write DOES change) and `Dropped` (a function,
    /// which a write replaces with a number).
    WriteOnly,
    /// A property read this pass could not follow: `t.handle`, and the binding a
    /// `var h = t.handle` leaves behind. Possibly undefined like any read, and
    /// held apart from [`Value::MaybeUndefined`] for the same reason
    /// [`Value::Given`] is - what a module requires is not what its caller hands
    /// it, and an operation handle read off an object is neither.
    Read,
    /// A parameter's value: possibly undefined like any argument, and chosen by
    /// the caller rather than by this module. Held apart from
    /// [`Value::MaybeUndefined`] for the one question only the origin answers -
    /// whether a module of one operation can claim the call a handle makes.
    Given,
    /// An accessor with a getter: reading it runs a body this pass does not
    /// read, so the value is unjudged, and two things follow that a bare
    /// [`Value::Unjudged`] does not carry. A write leaves the accessor standing
    /// rather than replacing it, and `JSON.stringify` runs the getter WHILE it
    /// serializes, so a body that touches the object reaches the keys still to
    /// be written.
    Getter,
    /// `null`, which is a key on the wire (`JSON.stringify` writes it) and is
    /// still what `??` gives way on. Held apart from [`Value::Defined`] for that
    /// second reason: `x ?? y` with a `null` `x` IS `y`.
    Null,
    /// An identifier, resolved against the enclosing bindings when read.
    Ref(String),
    Object(Vec<Prop>),
    Array(Vec<Value>),
    /// `a || b`: the result is `b` only when `a` is falsy, so a left side this
    /// pass knows to be truthy IS the value.
    OrElse(Box<Value>, Box<Value>),
    /// `a ?? b`: the result is `b` only when `a` is nullish, which is a
    /// different question from truthiness - `0 ?? x` is `0` and `0 || x` is
    /// `x` - and the two operators cannot share a node without answering one
    /// of them wrongly.
    Coalesce(Box<Value>, Box<Value>),
    /// `a && b`: can yield a falsy `a`, `undefined` included.
    AndThen(Box<Value>, Box<Value>),
    /// `c ? a : b`.
    Either(Box<Value>, Box<Value>),
    /// A call, with the module name when it takes a single string literal -
    /// which is how a Relay operation handle is written, `n("X.graphql")`. The
    /// arguments are not kept: what a call was handed says nothing about what it
    /// returns, and a handle is read from the require itself.
    Call(Option<String>),
}

#[derive(Debug, Clone, PartialEq)]
enum Prop {
    Key(String, Value),
    Spread(Value),
    /// A computed key: it names no variable that could be published.
    Unreadable,
}

/// What an expression can evaluate to, as far as the AST establishes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Definedness {
    /// No evaluation yields `undefined`.
    Defined,
    /// Can yield `undefined`, so the key can leave the wire.
    MaybeUndefined,
    /// A form this pass does not judge.
    Unjudged,
}

impl Definedness {
    fn presence(self) -> VariablePresence {
        match self {
            Definedness::Defined => VariablePresence::Always,
            Definedness::MaybeUndefined => VariablePresence::Conditional,
            Definedness::Unjudged => VariablePresence::Undetermined,
        }
    }
}

/// Which frame a write lands in.
#[derive(Debug, Clone, Copy)]
enum Scope {
    /// The block or function currently being visited: a `let` or a `const`.
    Current,
    /// The enclosing function: a `var`, which a block does not contain.
    Function,
    /// Wherever the name is already bound: an assignment updates that binding.
    Assignment,
}

/// Local bindings, innermost frame last.
///
/// The minifier reuses one-letter names across sibling functions, so a flat
/// module-wide table would resolve `t` in one function against another's
/// binding. Frames are pushed and popped with the function nodes themselves,
/// which is the only boundary that makes a name mean one thing.
#[derive(Default)]
struct Scopes {
    frames: Vec<HashMap<String, Value>>,
    /// Per frame, the names its function declares with `var` anywhere in its
    /// body. JS hoists those to the top of the function as `undefined`, so a
    /// call that precedes the declaration must not resolve the name against an
    /// enclosing binding. Consulted after the frames and before the module's own
    /// hoisted table, which is the shadowing order.
    frame_hoisted: Vec<HashMap<String, Value>>,
    /// Whether each frame is a function's, as opposed to a block's. `let` and
    /// `const` belong to the block that declares them and go out of scope with
    /// it; `var` belongs to the enclosing function and outlives the block.
    frame_is_function: Vec<bool>,
    /// Bindings the module declares at its own top level, collected before the
    /// walk. A closure resolves its free names when it RUNS, not where it sits,
    /// so `function f(){ …{a: x}… } var x = !0;` uses the defined `x`; walking in
    /// source order alone would classify `a` against a name not yet seen.
    ///
    /// Consulted only after the frames, so a real binding still wins and a later
    /// assignment still joins the prior one rather than replacing it - the rule
    /// that keeps a conditional rebinding conservative.
    hoisted: HashMap<String, Value>,
    /// Module-level names a module-level statement writes again after they are
    /// declared, with both values joined. A closure reads its free names when it
    /// RUNS, and the module's own initialization has finished by then, so inside
    /// a function these answer instead of the value standing at the point the
    /// function was walked.
    module_rewritten: HashMap<String, Value>,
    /// One log per branch being walked, innermost last. Each entry is a name the
    /// branch wrote and what it held when the branch began, which is what the
    /// path around the branch reaches.
    ///
    /// The write itself lands in the frame, so a call INSIDE the branch reads
    /// what the branch wrote - `if (t) { x = !0; fetchQuery(op, {a: x}) }` sends
    /// `a` on the only path that calls at all. The join with the pre-branch value
    /// happens on the way out, for the calls that follow.
    branches: Vec<Vec<BranchWrite>>,
    /// Every value written while a watch is open, for a block a `catch` can be
    /// entered from part-way through: the handler reads any of them, not only
    /// the one the block ended on.
    watched: Vec<Vec<(usize, String, Value)>>,
}

/// A name a branch wrote, with the value it had before the branch began.
struct BranchWrite {
    frame: usize,
    name: String,
    before: Option<Value>,
}

/// What one arm of an `if` left a name at, beside what it held before the
/// statement.
#[derive(Clone)]
struct ArmExit {
    frame: usize,
    name: String,
    before: Option<Value>,
    after: Option<Value>,
}

impl Scopes {
    fn push(&mut self, hoisted: HashMap<String, Value>) {
        self.push_frame(hoisted, true);
    }
    /// A lexical block: `let`/`const` inside it disappear with it.
    fn push_block(&mut self) {
        self.push_frame(HashMap::new(), false);
    }
    fn push_frame(&mut self, hoisted: HashMap<String, Value>, is_function: bool) {
        self.frames.push(HashMap::new());
        self.frame_hoisted.push(hoisted);
        self.frame_is_function.push(is_function);
    }
    fn pop(&mut self) {
        self.frames.pop();
        self.frame_hoisted.pop();
        self.frame_is_function.pop();
    }
    /// The innermost frame a `var` belongs to, skipping blocks.
    fn function_frame(&self) -> Option<usize> {
        self.frame_is_function
            .iter()
            .rposition(|is_function| *is_function)
    }

    /// The frame an assignment writes: the innermost one already binding the
    /// name, since that is the binding being updated, and the enclosing function
    /// only when nothing binds it yet.
    ///
    /// Writing to the function frame unconditionally left a block's `let` visible
    /// with its old value, because `lookup` reaches the block first.
    fn assignment_frame(&self, name: &str) -> Option<usize> {
        match self.frames.iter().rposition(|f| f.contains_key(name)) {
            Some(idx) => Some(idx),
            None => self.function_frame(),
        }
    }
    /// Bind a name, joining any binding already in this frame when the write is
    /// one a branch can skip.
    ///
    /// The scan has no control flow, so `var v = {}; if (flag) v = {a: !0};`
    /// would otherwise leave `v` at the conditional assignment and call `a`
    /// unconditional: two values may reach the call, which is what `Either`
    /// means everywhere else in this pass. A write at the straight-line level of
    /// its function does reach the call, though, and joining there is the
    /// opposite error - `v = {}; v = {a: !0}; fetchQuery(op, v)` sends `a` every
    /// time, and calling it `conditional` leaves a consumer with the optional
    /// field this whole dimension exists to remove.
    fn bind(&mut self, name: &str, value: Value) {
        self.bind_in(name, value, Scope::Current);
    }
    /// Bind in the enclosing FUNCTION scope rather than the current block, for a
    /// `var`, which a block does not contain.
    fn bind_function_scoped(&mut self, name: &str, value: Value) {
        self.bind_in(name, value, Scope::Function);
    }
    /// Update the binding an assignment targets, wherever it lives.
    fn bind_assignment(&mut self, name: &str, value: Value) {
        self.bind_in(name, value, Scope::Assignment);
    }
    fn bind_in(&mut self, name: &str, value: Value, scope: Scope) {
        let index = match scope {
            Scope::Function => self.function_frame(),
            Scope::Assignment => self.assignment_frame(name),
            Scope::Current => self.frames.len().checked_sub(1),
        };
        let Some(index) = index else {
            return;
        };
        self.write_frame(index, name, value);
    }

    /// Write a name in a frame that is already known, logging what it held when
    /// the branch being walked began.
    fn write_frame(&mut self, index: usize, name: &str, value: Value) {
        // A frame that has been popped takes its bindings with it: a write
        // replayed against it - the `finally` case, where what the finalizer
        // wrote is applied after its own block is gone - belongs to nothing
        // this pass can still read.
        if index >= self.frames.len() {
            return;
        }
        if let Some(log) = self.branches.last()
            && !log.iter().any(|w| w.frame == index && w.name == name)
        {
            // What the name held before this branch. A `var` whose first write is
            // inside the branch has no entry in the frame yet, only the
            // `undefined` the hoist put in this frame's table - and that
            // `undefined` is what the path around the branch reaches.
            let before = self.frames[index]
                .get(name)
                .or_else(|| self.frame_hoisted[index].get(name))
                .cloned();
            let write = BranchWrite {
                frame: index,
                name: name.to_string(),
                before,
            };
            self.branches
                .last_mut()
                .expect("a branch is open")
                .push(write);
        }
        // Every open watch, not only the innermost: a `try` inside a `try` is
        // still a point the outer handler can be entered from, and its writes
        // are states the outer block passed through.
        for watch in &mut self.watched {
            watch.push((index, name.to_string(), value.clone()));
        }
        self.frames[index].insert(name.to_string(), value);
    }

    /// Enter an arm that an earlier one can also reach: a `switch` case the
    /// case above it falls into, or a `catch` the block jumps into after some
    /// of its writes. Both the value from before the statement and the one that
    /// earlier arm left reach the code here, which is what `Either` says
    /// everywhere else in this pass.
    fn carry(&mut self, exits: &[ArmExit]) {
        let values: Vec<(usize, String, Value)> = exits
            .iter()
            .filter_map(|exit| Some((exit.frame, exit.name.clone(), exit.after.clone()?)))
            .collect();
        self.carry_values(&values);
    }

    /// The same for values named directly rather than read off an arm's exit: a
    /// `catch` is entered from any point in the block, so every value the block
    /// passed through reaches it and not only the one it ended on.
    fn carry_values(&mut self, values: &[(usize, String, Value)]) {
        for (frame, name, value) in values {
            if *frame >= self.frames.len() {
                continue;
            }
            let here = self.frames[*frame]
                .get(name)
                .or_else(|| self.frame_hoisted[*frame].get(name))
                .cloned();
            let joined = match here {
                Some(before) => either(before, value.clone()),
                None => value.clone(),
            };
            self.write_frame(*frame, name, joined);
        }
    }

    /// Start recording every value written from here on, for a block whose
    /// intermediate states another path can see.
    fn watch(&mut self) {
        self.watched.push(Vec::new());
    }

    /// Stop recording, and hand back what was written while it was open.
    fn watched(&mut self) -> Vec<(usize, String, Value)> {
        self.watched.pop().unwrap_or_default()
    }

    /// `var w = v` makes `w` another way of saying `v`, and it stays one only
    /// while `v` names the same object: `v = {…}` afterwards leaves `w` holding
    /// what it was handed. Following the name instead gave `w` an object it
    /// never saw. A write THROUGH an alias (`w.a = …`) is the opposite case and
    /// keeps the link, which is why this is not part of `bind_assignment`.
    fn detach_aliases(&mut self, name: &str) {
        let current = self.lookup(name).cloned().unwrap_or(Value::MaybeUndefined);
        let aliases: Vec<(usize, String)> = self
            .frames
            .iter()
            .enumerate()
            .flat_map(|(index, frame)| {
                frame.iter().filter_map(move |(alias, value)| match value {
                    Value::Ref(target) if target == name => Some((index, alias.clone())),
                    _ => None,
                })
            })
            .collect();
        for (frame, alias) in aliases {
            self.write_frame(frame, &alias, current.clone());
        }
    }

    /// Whether a frame binds the name itself, rather than inheriting it from an
    /// enclosing one.
    fn binds_here(&self, index: usize, name: &str) -> bool {
        self.frames
            .get(index)
            .is_some_and(|frame| frame.contains_key(name))
    }

    /// Start a branch: writes inside it are what the code inside it reads.
    fn enter_branch(&mut self) {
        self.branches.push(Vec::new());
    }

    /// End a branch WITHOUT joining: hand back what it wrote and put the values
    /// from before it back, so a sibling arm starts where this one did.
    fn take_branch(&mut self) -> Vec<ArmExit> {
        let log = self.branches.pop().unwrap_or_default();
        let mut exits = Vec::new();
        for write in log {
            if write.frame >= self.frames.len() {
                continue;
            }
            let after = self.frames[write.frame].remove(&write.name);
            if let Some(before) = &write.before {
                self.frames[write.frame].insert(write.name.clone(), before.clone());
            }
            exits.push(ArmExit {
                frame: write.frame,
                name: write.name,
                before: write.before,
                after,
            });
        }
        exits
    }

    /// Apply the two arms of an `if`: a name BOTH arms write reaches the code
    /// after them as one of their two values and never as the one from before,
    /// because no path gets past the statement without taking an arm.
    fn join_arms(&mut self, first: Vec<ArmExit>, second: Vec<ArmExit>) {
        self.join_all_arms(vec![first, second], true);
    }

    /// The same over any number of arms. `exhaustive` says whether some arm
    /// always runs: an `if`/`else` pair leaves no way past it, a `switch`
    /// without a `default` does, and a name every arm writes only loses its
    /// earlier value in the first case.
    fn join_all_arms(&mut self, arms: Vec<Vec<ArmExit>>, exhaustive: bool) {
        let count = arms.len();
        let mut merged: Vec<(ArmExit, usize)> = Vec::new();
        for arm in arms {
            for exit in arm {
                match merged
                    .iter_mut()
                    .find(|(m, _)| m.frame == exit.frame && m.name == exit.name)
                {
                    Some((m, written)) => {
                        m.after = match (m.after.take(), exit.after) {
                            (Some(a), Some(b)) => Some(either(a, b)),
                            (a, b) => a.or(b),
                        };
                        *written += 1;
                    }
                    None => merged.push((exit, 1)),
                }
            }
        }
        for (mut exit, written) in merged {
            if exit.frame >= self.frames.len() {
                continue;
            }
            // Written on every path through the statement, so what it held
            // before it is a value nothing below can still see.
            if exhaustive && written == count {
                exit.before = None;
            }
            let Some(after) = exit.after else {
                continue;
            };
            let value = match &exit.before {
                Some(before) => either(before.clone(), after),
                None => after,
            };
            self.frames[exit.frame].insert(exit.name.clone(), value);
            if let Some(outer) = self.branches.last_mut()
                && !outer
                    .iter()
                    .any(|w| w.frame == exit.frame && w.name == exit.name)
            {
                outer.push(BranchWrite {
                    frame: exit.frame,
                    name: exit.name,
                    before: exit.before,
                });
            }
        }
    }

    /// End a branch, joining each name it wrote with the value the path around
    /// the branch carries. A frame pushed inside the branch is already gone with
    /// its bindings, so a write recorded against it needs no join.
    fn leave_branch(&mut self) {
        let Some(log) = self.branches.pop() else {
            return;
        };
        for write in log {
            if write.frame >= self.frames.len() {
                continue;
            }
            if let Some(before) = write.before {
                if let Some(after) = self.frames[write.frame].remove(&write.name) {
                    self.frames[write.frame]
                        .insert(write.name.clone(), either(before.clone(), after));
                }
                // An enclosing branch joins against the value from before IT
                // began, so it has to learn about this name too.
                if let Some(outer) = self.branches.last_mut()
                    && !outer
                        .iter()
                        .any(|w| w.frame == write.frame && w.name == write.name)
                {
                    outer.push(BranchWrite {
                        frame: write.frame,
                        name: write.name,
                        before: Some(before),
                    });
                }
            }
        }
    }
    /// Innermost scope outward, and within each scope its bindings before its
    /// hoisted names.
    ///
    /// Not all frames and then all hoisted tables: a name hoisted in the inner
    /// function shadows an enclosing binding of the same spelling, and checking
    /// every frame first would resolve `var x` inside `f` against the module's
    /// `x` - the shadowing this table exists to provide.
    fn lookup(&self, name: &str) -> Option<&Value> {
        // Inside a function, a name the module writes again after declaring it
        // is whatever those writes leave: the code here runs after all of them,
        // however early in the file it is written.
        let inside_function = self.frames.len() > 1;
        if inside_function
            && let Some(rewritten) = self.module_rewritten.get(name)
            && !self
                .frames
                .iter()
                .skip(1)
                .zip(self.frame_hoisted.iter().skip(1))
                .any(|(bound, hoisted)| bound.contains_key(name) || hoisted.contains_key(name))
        {
            return Some(rewritten);
        }
        self.frames
            .iter()
            .zip(&self.frame_hoisted)
            .rev()
            .find_map(|(bound, hoisted)| bound.get(name).or_else(|| hoisted.get(name)))
            .or_else(|| self.hoisted.get(name))
    }
    /// The name that owns what `name` refers to: `var w = v` makes `w` another
    /// way of saying `v`, and a write through either reaches one object.
    fn alias_target(&self, name: &str, depth: usize) -> String {
        if depth >= MAX_DEPTH {
            return name.to_string();
        }
        match self.lookup(name) {
            Some(Value::Ref(target)) => {
                let target = target.clone();
                self.alias_target(&target, depth + 1)
            }
            _ => name.to_string(),
        }
    }
    /// Follow an identifier to what it is bound to.
    fn resolve<'v>(&'v self, value: &'v Value, depth: usize) -> &'v Value {
        match value {
            Value::Ref(name) if depth < MAX_DEPTH => match self.lookup(name) {
                Some(bound) => self.resolve(bound, depth + 1),
                None => value,
            },
            _ => value,
        }
    }
}

// ─── expression → value ──────────────────────────────────────────────────────

fn convert(expr: &Expression, depth: usize) -> Value {
    if depth >= MAX_DEPTH {
        return Value::Unjudged;
    }
    let next = depth + 1;
    match expr {
        Expression::ObjectExpression(o) => Value::Object(convert_props(o, next)),
        Expression::ArrayExpression(a) => Value::Array(
            a.elements
                .iter()
                .map(|el| match el {
                    ArrayExpressionElement::SpreadElement(_) => Value::Unjudged,
                    ArrayExpressionElement::Elision(_) => Value::MaybeUndefined,
                    other => other
                        .as_expression()
                        .map(|e| convert(e, next))
                        .unwrap_or(Value::Unjudged),
                })
                .collect(),
        ),

        Expression::BooleanLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::TemplateLiteral(_)
        // Every binary operator (`===`, `!==`, `<`, `+`, `in`, `instanceof`, …)
        // yields a primitive. This is the arm that classifies WA's `x === !0`
        // coercion, which is the whole finding.
        | Expression::BinaryExpression(_) => match falsy_literal(expr) {
            Some(false) => Value::Truthy,
            _ => Value::Defined,
        },

        // A defined value is not the same as a value that survives the wire.
        // `JSON.stringify` drops a property whose value is a function, so
        // `{a: () => !0}` serializes to `{}` and the key is never sent. Being
        // defined is the test for `undefined`, not proof the key arrives.
        Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_)
        | Expression::ClassExpression(_) => Value::Dropped,

        // `new X()` never evaluates to `undefined`, but the instance decides its
        // own serialization: a `toJSON` returning `undefined` drops the key.
        // Which class it is, and what it does there, is not something this pass
        // establishes.
        // A key holding `null` is written, and `x ?? y` with a `null` `x` is
        // `y`: the two facts live in one variant of their own.
        Expression::NullLiteral(_) => Value::Null,

        Expression::NewExpression(_) => Value::Unjudged,

        // `!x`, `!!x`, `typeof x`, `-x` yield primitives; `void x` IS `undefined`,
        // so it is the one unary that does not.
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::Void => Value::MaybeUndefined,
            // `!0` is how the minifier writes `true`, and its truthiness is as
            // readable as the literal's.
            _ => match falsy_literal(expr) {
                Some(false) => Value::Truthy,
                _ => Value::Defined,
            },
        },

        Expression::LogicalExpression(l) => match l.operator {
            // `!0 || x` never evaluates `x`, and neither does `0 ?? x`: one asks
            // whether the left side is truthy and the other whether it is
            // nullish, and a literal answers without the right side running. The
            // fallback arm below decides on the right operand, which for these
            // two is an operand the expression never reaches.
            LogicalOperator::Or => match falsy_literal(&l.left) {
                Some(false) => convert(&l.left, next),
                Some(true) => convert(&l.right, next),
                None => Value::OrElse(
                    Box::new(convert(&l.left, next)),
                    Box::new(convert(&l.right, next)),
                ),
            },
            LogicalOperator::Coalesce => match nullish_literal(&l.left) {
                Some(false) => convert(&l.left, next),
                Some(true) => convert(&l.right, next),
                None => Value::Coalesce(
                    Box::new(convert(&l.left, next)),
                    Box::new(convert(&l.right, next)),
                ),
            },
            // `false && x` never evaluates `x`: the expression IS the left side,
            // and a literal there settles it either way. Only an operand this
            // pass cannot decide leaves both in play.
            LogicalOperator::And => match falsy_literal(&l.left) {
                Some(true) => convert(&l.left, next),
                Some(false) => convert(&l.right, next),
                None => Value::AndThen(
                    Box::new(convert(&l.left, next)),
                    Box::new(convert(&l.right, next)),
                ),
            },
        },

        // `t == null ? void 0 : t.x` is how the minifier writes an optional
        // chain, and its `void 0` arm is what makes that form conditional.
        Expression::ConditionalExpression(c) => match memoised(c) {
            // `e !== void 0 ? e : e = n("X.graphql")` is the memoising require:
            // one branch reads the binding the other writes, so both arms are
            // the assigned value and the ternary is not a choice between two
            // things. Kept as that value, because the alternative is resolving
            // `e` later, in whatever scope the read happens to sit in - and the
            // job functions around these handles reuse the same letters for
            // their own parameters.
            Some(memo) => convert(memo, next),
            // A literal test is not a choice at all: `!1 ? void 0 : !0` is the
            // second arm and nothing else.
            None if static_truth(&c.test).is_some() => match static_truth(&c.test) {
                Some(true) => convert(&c.consequent, next),
                _ => convert(&c.alternate, next),
            },
            None => Value::Either(
                Box::new(convert(&c.consequent, next)),
                Box::new(convert(&c.alternate, next)),
            ),
        },

        Expression::SequenceExpression(s) => match s.expressions.last() {
            Some(last) => convert(last, next),
            None => Value::Unjudged,
        },
        Expression::ParenthesizedExpression(p) => convert(&p.expression, next),
        // A logical assignment can yield the LEFT side without ever evaluating
        // the right: `x &&= !0` is `undefined` when `x` is. Only a plain `=`
        // (or an arithmetic compound, which yields a primitive) is its right side.
        Expression::AssignmentExpression(a) => assignment_value(a, next),

        // A property read yields `undefined` for any key the object lacks, and an
        // optional chain yields it for a nullish base. Both are the plain
        // passthrough WA writes when a caller's options object supplies the value.
        Expression::StaticMemberExpression(_)
        | Expression::ComputedMemberExpression(_)
        | Expression::PrivateFieldExpression(_)
        | Expression::ChainExpression(_) => Value::Read,

        // `undefined` too: it is a name like any other, and a binding of that
        // spelling holds whatever it was given. With nothing bound to it, the
        // reference resolves to nothing, which is the value it is named for.
        Expression::Identifier(id) => Value::Ref(id.name.as_str().to_string()),

        // `x++` / `++x` evaluate to a number: `NaN` when the operand was not one,
        // which serializes as `null` with the key still there.
        Expression::UpdateExpression(_) => Value::Defined,

        // The require a module handle comes from takes the module name and
        // nothing else - `n("X.graphql")` - so a call handed more than that is
        // a call whose name this pass does not know, whatever its first
        // argument spells. It cannot tell that require from a helper of the
        // same shape, which is why a call is never this operation's by
        // elimination: see `supplied_from_outside_at`.
        Expression::CallExpression(c) if c.arguments.len() == 1 => {
            Value::Call(wa_oxc::first_string_arg(c).map(str::to_string))
        }
        Expression::CallExpression(_) => Value::Call(None),

        _ => Value::Unjudged,
    }
}

fn convert_props(obj: &ObjectExpression, depth: usize) -> Vec<Prop> {
    let pairs = accessor_pairs(obj);
    obj.properties
        .iter()
        .zip(pairs)
        .map(|(property, paired)| match property {
            ObjectPropertyKind::ObjectProperty(p) => match static_key(&p.key) {
                Some(key) => {
                    let value =
                        accessor(property, paired).unwrap_or_else(|| convert(&p.value, depth));
                    Prop::Key(key, value)
                }
                None => Prop::Unreadable,
            },
            ObjectPropertyKind::MethodProperty(p) => match static_key(&p.key) {
                Some(key) => {
                    let value = accessor(property, paired).unwrap_or(Value::Dropped);
                    Prop::Key(key, value)
                }
                None => Prop::Unreadable,
            },
            // `{...null}` and `{...void 0}` are no-ops: object spread ignores a
            // nullish source rather than failing, so the keys written beside it
            // stand. Reading the source as unknown withdrew them instead. Only
            // the two spellings that cannot be anything else - `undefined` is a
            // name, and this function has no scope to ask whether it is bound.
            ObjectPropertyKind::SpreadProperty(s) => match spreads_nothing(&s.argument) {
                true => Prop::Spread(Value::Object(Vec::new())),
                false => Prop::Spread(convert(&s.argument, depth)),
            },
        })
        .collect()
}

/// The names a pattern introduces through a rest element: `{...x}` and
/// `[...x]`, at any depth of nesting.
/// What a destructuring pattern hands each name it introduces, when the value
/// it takes apart is one this pass can read.
///
/// `var {x} = {x: v}` hands `x` the very object `v` names, so a `delete x.a`
/// through the new name removes the key from the object a call later sends.
/// Binding an unrelated unknown there hid that write and left the key reading
/// as always sent. Only object and array references travel: for anything else
/// the name keeps the conservative value the pattern bound before, which is
/// what an unreadable source leaves too.
fn destructured_values(
    pattern: &oxc_ast::ast::BindingPattern,
    source: Option<Value>,
    scopes: &Scopes,
    depth: usize,
    out: &mut Vec<(String, Value)>,
) {
    if depth >= MAX_DEPTH {
        return;
    }
    let next = depth + 1;
    match pattern {
        oxc_ast::ast::BindingPattern::BindingIdentifier(id) => {
            let Some(value) = source else {
                return;
            };
            if matches!(
                scopes.resolve(&value, 0),
                Value::Object(_) | Value::Array(_)
            ) {
                out.push((id.name.to_string(), value));
            }
        }
        oxc_ast::ast::BindingPattern::ObjectPattern(object) => {
            for property in &object.properties {
                let key = static_key(&property.key);
                let value = key.and_then(|key| {
                    source
                        .as_ref()
                        .and_then(|source| readable_property(source, &key, scopes))
                });
                destructured_values(&property.value, value, scopes, next, out);
            }
        }
        oxc_ast::ast::BindingPattern::ArrayPattern(array) => {
            let items = source.as_ref().map(|source| scopes.resolve(source, 0));
            for (index, element) in array.elements.iter().enumerate() {
                let Some(element) = element.as_binding_pattern() else {
                    continue;
                };
                // Only a literal array reads by position: a spread inside one
                // shifts every element after it by however many it yields.
                let value = match items {
                    Some(Value::Array(items)) => items.get(index).cloned(),
                    _ => None,
                };
                destructured_values(element, value, scopes, next, out);
            }
        }
        // `{x = d}` takes the default whenever the property is missing or
        // `undefined`. Only object and array references travel out of here and
        // neither one is `undefined`, so where the source reads the default is
        // not the value and the name still aliases what was there.
        oxc_ast::ast::BindingPattern::AssignmentPattern(assignment) => {
            destructured_values(&assignment.left, source, scopes, next, out);
        }
    }
}

/// The value an object literal holds under a key, when nothing in it can be
/// hiding another write to that key. A spread after the key may overwrite it
/// and a key this pass cannot read may BE it, so either one leaves the answer
/// unknown rather than the value written here.
fn readable_property(source: &Value, key: &str, scopes: &Scopes) -> Option<Value> {
    let Value::Object(props) = scopes.resolve(source, 0) else {
        return None;
    };
    let mut found = None;
    for prop in props {
        match prop {
            Prop::Key(name, value) => {
                if name == key {
                    found = Some(value.clone());
                }
            }
            _ => return None,
        }
    }
    found
}

fn rest_names(pattern: &oxc_ast::ast::BindingPattern) -> Vec<String> {
    let mut out = Vec::new();
    collect_rest_names(pattern, &mut out);
    out
}

fn collect_rest_names(pattern: &oxc_ast::ast::BindingPattern, out: &mut Vec<String>) {
    match pattern {
        oxc_ast::ast::BindingPattern::ObjectPattern(object) => {
            for property in &object.properties {
                collect_rest_names(&property.value, out);
            }
            if let Some(rest) = &object.rest {
                for ident in rest.argument.get_binding_identifiers() {
                    out.push(ident.name.as_str().to_string());
                }
            }
        }
        oxc_ast::ast::BindingPattern::ArrayPattern(array) => {
            for element in &array.elements {
                if let Some(pattern) = element.as_binding_pattern() {
                    collect_rest_names(pattern, out);
                }
            }
            if let Some(rest) = &array.rest {
                for ident in rest.argument.get_binding_identifiers() {
                    out.push(ident.name.as_str().to_string());
                }
            }
        }
        oxc_ast::ast::BindingPattern::AssignmentPattern(assignment) => {
            collect_rest_names(&assignment.left, out);
        }
        oxc_ast::ast::BindingPattern::BindingIdentifier(_) => {}
    }
}

/// The value an accessor property serializes to, for the two property kinds
/// that are not the function they are written as: `JSON.stringify` calls a
/// getter and writes what it RETURNS, which is a body this pass does not read,
/// and a set-only property reads as `undefined`, which is no key at all.
fn accessor(property: &ObjectPropertyKind, paired: bool) -> Option<Value> {
    match property {
        ObjectPropertyKind::MethodProperty(method) => match method.kind {
            oxc_ast::ast::ObjectMethodKind::Get => Some(Value::Getter),
            // A setter beside a getter of the same name is one accessor with both
            // halves, and `JSON.stringify` reads the getter half. A set-ONLY
            // property reads as `undefined` and is no key on the wire - and it
            // stays that way through a write, which is what `Dropped` says and a
            // bare `undefined` does not.
            oxc_ast::ast::ObjectMethodKind::Set => match paired {
                true => Some(Value::Getter),
                false => Some(Value::WriteOnly),
            },
            oxc_ast::ast::ObjectMethodKind::Method => None,
        },
        _ => None,
    }
}

/// Per property of an object literal, whether it is a setter completing a getter
/// that still stands: `{get a(){…}, set a(v){…}}` is one accessor and serializes
/// through its getter, while `{get a(){…}, a: 1, set a(v){…}}` ends at a setter
/// alone, because the data property in between replaced the accessor. Read in
/// source order for that reason.
/// Every key an object literal writes when it is spread, including through the
/// literals spread inside it. `None` when it carries a source this pass cannot
/// enumerate, which is a spread that may write anything.
fn spread_keys(object: &ObjectExpression) -> Option<Vec<String>> {
    let mut keys = Vec::new();
    for property in &object.properties {
        match property {
            ObjectPropertyKind::ObjectProperty(p) => keys.push(static_key(&p.key)?),
            ObjectPropertyKind::MethodProperty(p) => keys.push(static_key(&p.key)?),
            ObjectPropertyKind::SpreadProperty(spread) => match &spread.argument {
                Expression::ObjectExpression(inner) => keys.extend(spread_keys(inner)?),
                other if spreads_nothing(other) => {}
                _ => return None,
            },
        }
    }
    Some(keys)
}

fn accessor_pairs(object: &ObjectExpression) -> Vec<bool> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Standing {
        Init,
        Get,
        Set,
    }
    let mut standing: HashMap<String, Standing> = HashMap::new();
    object
        .properties
        .iter()
        .map(|property| {
            let (kind, key) = match property {
                ObjectPropertyKind::ObjectProperty(p) => (Standing::Init, static_key(&p.key)),
                ObjectPropertyKind::MethodProperty(p) => {
                    let kind = match p.kind {
                        oxc_ast::ast::ObjectMethodKind::Get => Standing::Get,
                        oxc_ast::ast::ObjectMethodKind::Set => Standing::Set,
                        oxc_ast::ast::ObjectMethodKind::Method => Standing::Init,
                    };
                    (kind, static_key(&p.key))
                }
                ObjectPropertyKind::SpreadProperty(spread) => {
                    // A spread writes keys of its own over what stands: the ones it
                    // names when they can be read, and any of them when they
                    // cannot. Either way a setter below it is no longer completing
                    // the getter above.
                    match &spread.argument {
                        Expression::ObjectExpression(inner) => match spread_keys(inner) {
                            Some(keys) => {
                                for key in keys {
                                    standing.remove(&key);
                                }
                            }
                            None => standing.clear(),
                        },
                        // `...null`, `...!1`: a source with no key to copy
                        // writes nothing at all, so what stood before it stands
                        // after.
                        other if spreads_nothing(other) => {}
                        _ => standing.clear(),
                    }
                    return false;
                }
            };
            let Some(key) = key else {
                return false;
            };
            let before = standing.get(&key).copied();
            let paired = kind == Standing::Set && before == Some(Standing::Get);
            // A getter and a setter of one name are halves of one accessor, so
            // neither replaces the other; anything else replaces what stood.
            let now = match (before, kind) {
                (Some(Standing::Set), Standing::Get) => Standing::Get,
                (_, kind) => kind,
            };
            standing.insert(key, now);
            paired
        })
        .collect()
}

fn static_key(key: &PropertyKey) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StringLiteral(s) | PropertyKey::StaticStringLiteral(s) => {
            Some(s.value.as_str()?.to_string())
        }
        _ => None,
    }
}

// ─── classification ──────────────────────────────────────────────────────────

/// Whether a value can evaluate to `undefined`.
///
/// The three verdicts are the three presence states, so every judgement about a
/// key is made here once, from JS's own evaluation rules rather than from what
/// the key is called.
fn definedness(value: &Value, scopes: &Scopes, depth: usize) -> Definedness {
    if depth >= MAX_DEPTH {
        return Definedness::Unjudged;
    }
    let next = depth + 1;
    match value {
        Value::Defined | Value::Truthy | Value::Null | Value::Object(_) | Value::Array(_) => {
            Definedness::Defined
        }
        Value::MaybeUndefined | Value::Read | Value::Given | Value::Dropped | Value::WriteOnly => {
            Definedness::MaybeUndefined
        }
        Value::Unjudged | Value::Call(_) | Value::Getter => Definedness::Unjudged,
        // `a || b` is `b` only when `a` is falsy. A left side this pass knows to
        // be truthy is therefore the value, an object, an array and a function
        // included - and a function is the one whose key `JSON.stringify` drops.
        Value::OrElse(lhs, rhs) => match scopes.resolve(lhs, 0) {
            Value::Truthy | Value::Object(_) | Value::Array(_) => definedness(lhs, scopes, next),
            Value::Dropped => Definedness::MaybeUndefined,
            // A left side that is one of two things is asked one arm at a time:
            // `(t ? function(){} : !1) || !0` yields the function on the path
            // where `t` holds, and a key holding a function is no key at all.
            Value::Either(a, b) => {
                definedness(&Value::OrElse(a.clone(), rhs.clone()), scopes, next).max(definedness(
                    &Value::OrElse(b.clone(), rhs.clone()),
                    scopes,
                    next,
                ))
            }
            _ => definedness(rhs, scopes, next),
        },
        // `a ?? b` asks the other question: `0 ?? b` is `0`, which `a || b`
        // would have thrown away. Anything this pass knows to be neither `null`
        // nor `undefined` is the value.
        Value::Coalesce(lhs, rhs) => match scopes.resolve(lhs, 0) {
            Value::Defined | Value::Truthy | Value::Object(_) | Value::Array(_) => {
                definedness(lhs, scopes, next)
            }
            Value::Dropped => Definedness::MaybeUndefined,
            Value::Either(a, b) => {
                definedness(&Value::Coalesce(a.clone(), rhs.clone()), scopes, next).max(
                    definedness(&Value::Coalesce(b.clone(), rhs.clone()), scopes, next),
                )
            }
            _ => definedness(rhs, scopes, next),
        },
        // `a && b` is `b` whenever `a` is truthy, and a function always is.
        // `null && b` is `null`, a value `JSON.stringify` writes, so the right
        // side never gets to decide there.
        Value::AndThen(lhs, rhs) => match scopes.resolve(lhs, 0) {
            Value::Dropped => definedness(rhs, scopes, next),
            Value::Null => Definedness::Defined,
            _ => definedness(lhs, scopes, next).max(definedness(rhs, scopes, next)),
        },
        Value::Either(a, b) => definedness(a, scopes, next).max(definedness(b, scopes, next)),
        Value::Ref(name) => match scopes.lookup(name) {
            Some(bound) => definedness(bound, scopes, next),
            // `NaN` and `Infinity` are numbers, and a key holding one is on the
            // wire - `JSON.stringify` writes both as `null`, key and all. Only
            // where nothing has bound the name, because a binding of that
            // spelling is a name like any other.
            None if name == "NaN" || name == "Infinity" => Definedness::Defined,
            // A binding from outside this module's bodies - a parameter, an
            // import. It is a passthrough, and a passthrough can be `undefined`.
            None => Definedness::MaybeUndefined,
        },
    }
}

/// Whether a value can be `undefined` at run time, which is a different question
/// from whether the key holding it reaches the wire.
///
/// A default parameter substitutes for `undefined` and for nothing else, so a
/// function or a class argument keeps the parameter it was passed to even though
/// `JSON.stringify` drops the key it ends up in.
fn may_be_undefined(value: &Value, scopes: &Scopes, depth: usize) -> bool {
    if depth >= MAX_DEPTH {
        return true;
    }
    let next = depth + 1;
    match value {
        Value::Defined
        | Value::Truthy
        | Value::Null
        | Value::Object(_)
        | Value::Array(_)
        | Value::Dropped => false,
        Value::MaybeUndefined
        | Value::Read
        | Value::Given
        | Value::WriteOnly
        | Value::Unjudged
        | Value::Call(_)
        | Value::Getter => true,
        // `a || b` is `a` whenever `a` is truthy, and a function is.
        Value::OrElse(lhs, rhs) => match scopes.resolve(lhs, 0) {
            Value::Truthy | Value::Object(_) | Value::Array(_) | Value::Dropped => false,
            _ => may_be_undefined(rhs, scopes, next),
        },
        Value::Coalesce(lhs, rhs) => match scopes.resolve(lhs, 0) {
            Value::Defined
            | Value::Truthy
            | Value::Object(_)
            | Value::Array(_)
            | Value::Dropped => false,
            _ => may_be_undefined(rhs, scopes, next),
        },
        // `a && b` is `a` when `a` is falsy and `b` when it is not. `null && b`
        // is therefore `null`, which is a value and not `undefined`, whatever
        // the right side holds.
        Value::AndThen(lhs, rhs) => match scopes.resolve(lhs, 0) {
            Value::Null => false,
            _ => may_be_undefined(lhs, scopes, next) || may_be_undefined(rhs, scopes, next),
        },
        Value::Either(lhs, rhs) => {
            may_be_undefined(lhs, scopes, next) || may_be_undefined(rhs, scopes, next)
        }
        Value::Ref(name) => match scopes.lookup(name) {
            Some(bound) => may_be_undefined(bound, scopes, next),
            None => name != "NaN" && name != "Infinity",
        },
    }
}

/// One call site's answer for the whole variables object.
type SiteTree = BTreeMap<String, VariablePresenceNode>;

/// [`classify_object`], plus the paths under it whose keys are not fully known:
/// each names an object a spread or a computed key may still be writing into,
/// the empty path being this object itself. A sibling site must not answer for
/// those keys, so they are withdrawn once every site has been merged.
fn classify_object_reporting(
    props: &[Prop],
    scopes: &Scopes,
    diag: &mut PresenceDiagnostics,
    depth: usize,
) -> (SiteTree, Vec<Opaque>) {
    let mut opaque: Vec<Opaque> = Vec::new();
    let mut out: SiteTree = BTreeMap::new();
    // Whether a getter above the key being read runs while the object is
    // serialized, so what it leaves for the keys below it is not this literal's
    // to say. Only a getter that is still the property at the end of the
    // literal: `{get a(){…}, a: !0}` is a data property by the time anything is
    // serialized, and the body written above it never runs.
    let mut serializing_runs_code = false;
    let mut already_written: BTreeSet<String> = BTreeSet::new();
    let standing_getters = standing_getters(props);
    // A spread whose source resolves back through itself (`var e = {...e}`)
    // would otherwise descend forever, and an extractor that aborts publishes
    // nothing at all.
    if depth >= MAX_DEPTH {
        diag.unreadable_spreads += 1;
        return (out, vec![Opaque::here()]);
    }
    for (index, prop) in props.iter().enumerate() {
        // A key is serialized where it is first written, so a getter standing on
        // one written earlier - `{a: !0, get a(){…}}` - runs at THAT point.
        // Every key below it is written while its body may still be running; the
        // ones above are on the wire already, and a later write to one of them
        // changes only its value, not when it was serialized.
        if !serializing_runs_code && standing_getters.contains(&index) {
            serializing_runs_code = true;
            already_written = out.keys().cloned().collect();
        }
        match prop {
            Prop::Unreadable => {
                // A computed key names something this pass cannot read, and that
                // something may be a key already written: `{a: !0, [k]: void 0}`
                // drops `a` when `k` is `"a"`. Same rule as an unreadable spread,
                // and a later explicit write still restores the key.
                diag.unreadable_keys += 1;
                opaque.push(Opaque::here());
                for node in out.values_mut() {
                    withdraw(node);
                }
            }
            // `JSON.stringify` calls an object's own `toJSON` and serializes what
            // that returns, so the keys written beside it may reach the wire or
            // may not - and what the hook returns is a function body this pass
            // does not read. Only when the value is one it will call: `{toJSON:
            // null}` is serialized as an ordinary key of that name.
            Prop::Key(key, value) if key == "toJSON" && may_be_called(value, scopes, depth) => {
                opaque.push(Opaque::here());
                for node in out.values_mut() {
                    withdraw(node);
                }
            }
            // `JSON.stringify` runs a getter while it serializes, and the body
            // it runs is one this pass does not read: `{get b(){delete this.a;
            // return !0}, a: !0}` writes `b` and then has no `a` left to write.
            // Only the keys after it are at risk - the ones before it are on the
            // wire already - and the getter may add keys as easily as take them
            // away, which is what the opaque path says.
            Prop::Key(key, Value::Getter) => {
                opaque.push(Opaque::here());
                out.insert(
                    key.clone(),
                    VariablePresenceNode::leaf(VariablePresence::Undetermined),
                );
            }
            Prop::Key(key, value) => {
                // Replaces rather than merges: within one literal the last write
                // to a key IS the value, so `{...base, a: !0}` is `a: !0` however
                // `base` wrote it. Merging here would publish a key the client
                // always sends as omissible, which is the defect this whole
                // dimension exists to remove, only pointing the other way.
                let (mut node, nested) =
                    classify_value_reporting(value, scopes, diag, depth, VariablePresence::Always);
                for mut nested in nested {
                    nested.path.insert(0, Step::Field(key.clone()));
                    opaque.push(nested);
                }
                if serializing_runs_code && !already_written.contains(key) {
                    withdraw(&mut node);
                }
                out.insert(key.clone(), node);
            }
            Prop::Spread(source) => {
                // `...(cond ? {a: 1} : {})` and `...(cond && {a: 1})` are how WA
                // adds a key only under a gate: the keys are real and every one
                // of them is conditional. An ungated spread of a literal passes
                // its keys through unchanged.
                let (source, gated) = spread_source(source, scopes);
                // `...undefined` where nothing has bound that name spreads
                // nothing, the same as `...null`. It is read here rather than in
                // `convert`, which has no scopes to ask with - and a binding of
                // that spelling holds whatever it was given, so it falls through
                // to the unreadable arm below.
                if matches!(source, Value::Ref(name) if name == "undefined")
                    && scopes.lookup("undefined").is_none()
                {
                    continue;
                }
                let floor = if gated {
                    VariablePresence::Conditional
                } else {
                    VariablePresence::Always
                };
                match scopes.resolve(source, 0) {
                    Value::Object(inner) => {
                        // The nested object's own opacity travels outward: with
                        // `var base = {...opts}; fetchQuery(op, {...base})` the
                        // unreadable `opts` is inside `base`, and dropping the
                        // flag here would let the outer site read as fully known.
                        let (nested, nested_opaque) =
                            classify_object_reporting(inner, scopes, diag, depth + 1);
                        // The spread's keys land in THIS object, so the paths it
                        // could not read do too.
                        opaque.extend(nested_opaque);
                        for (k, mut node) in nested {
                            node.presence = node.presence.weaker(floor);
                            // A getter above runs while these keys are written,
                            // exactly as it does for the ones written by name.
                            // Except where the spread only overwrites a key
                            // written above the getter: that one was serialized
                            // before the body ran.
                            if serializing_runs_code && !already_written.contains(&k) {
                                withdraw(&mut node);
                            }
                            // A later spread overwrites the keys it carries, the
                            // same order rule the explicit keys follow.
                            out.insert(k, node);
                        }
                    }
                    // A spread whose keys cannot be enumerated writes an unknown
                    // set of them, `undefined` included, over everything already
                    // written. So it does not merely fail to add keys: it
                    // withdraws what was established before it, which is the one
                    // way an unread expression could otherwise leave an `always`
                    // standing that the client contradicts.
                    _ => {
                        diag.unreadable_spreads += 1;
                        opaque.push(Opaque::here());
                        for node in out.values_mut() {
                            withdraw(node);
                        }
                    }
                }
            }
        }
    }
    // Every key this object ends up carrying is one the site itself wrote, at a
    // value it read: `{...opts, a: !0}` writes `a` after the spread whatever
    // `opts` holds. Only the keys it does NOT carry are the ones an unreadable
    // spread might be supplying, and only those are withdrawn once the sites are
    // merged.
    let serialized_whole = props.iter().any(|p| match p {
        Prop::Key(key, value) => key == "toJSON" && may_be_called(value, scopes, depth),
        _ => false,
    });
    // `JSON.stringify` asks the object for its own serialization before it
    // enumerates a single key, so the hook takes every sibling with it and not
    // only the ones written above it. Withdrawing where the key sits published
    // whatever came after it as always sent.
    if serialized_whole {
        for node in out.values_mut() {
            withdraw(node);
        }
    }
    for record in &mut opaque {
        if record.path.is_empty() && !serialized_whole {
            record.written = out.keys().cloned().collect();
        }
    }
    (out, opaque)
}

/// An object whose keys are not fully known, by the path that reaches it, with
/// the keys the site did write there.
struct Opaque {
    path: Vec<Step>,
    written: Vec<String>,
}

impl Opaque {
    fn here() -> Self {
        Opaque {
            path: Vec::new(),
            written: Vec::new(),
        }
    }
}

/// One step of a path into a presence tree.
enum Step {
    Field(String),
    Item,
}

/// Reduce a verdict and everything under it to `undetermined`.
fn withdraw(node: &mut VariablePresenceNode) {
    node.presence = node.presence.weaker(VariablePresence::Undetermined);
    withdraw_children(node);
}

/// The properties that are still accessors with a getter once the literal is
/// built, by position. A later write to the same key replaces the accessor, so
/// the body written at this position is one nothing ever runs.
fn standing_getters(props: &[Prop]) -> Vec<usize> {
    // Where each key is FIRST written, which is where it sits in the order
    // `JSON.stringify` walks: `{get a(){…}, b: !0, set a(v){…}}` serializes `a`
    // before `b`, so the getter's body runs before `b` is written however far
    // down the setter completing it is.
    let mut first: HashMap<&str, usize> = HashMap::new();
    let mut standing: HashMap<&str, bool> = HashMap::new();
    let mut order: Vec<&str> = Vec::new();
    for (index, prop) in props.iter().enumerate() {
        // A spread writes keys of its own, and a computed key names one this
        // pass cannot read. Either may cover an accessor written above - or may
        // not, in which case its getter still runs - so what stands is kept
        // rather than forgotten.
        let Prop::Key(key, value) = prop else {
            continue;
        };
        if let std::collections::hash_map::Entry::Vacant(slot) = first.entry(key.as_str()) {
            slot.insert(index);
            order.push(key.as_str());
        }
        standing.insert(key.as_str(), matches!(value, Value::Getter));
    }
    order
        .into_iter()
        .filter(|key| standing[key])
        .filter_map(|key| first.get(key).copied())
        .collect()
}

/// Withdraw everything under a node without touching the node's own verdict.
///
/// A list element is not a key, so `VariablePresenceNode::items` fixes its
/// presence at `always` by construction and `scripts/lint-ir.py` rejects any
/// other value. Recursing into it with the full withdrawal would move it to
/// `undetermined` and make the document unpublishable - the keys under it are
/// what the uncertainty applies to.
fn withdraw_children(node: &mut VariablePresenceNode) {
    for child in node.fields.values_mut() {
        withdraw(child);
    }
    if let Some(items) = node.items.as_deref_mut() {
        withdraw_children(items);
    }
}

/// The object a spread copies from, and whether a condition gates it.
fn spread_source<'v>(value: &'v Value, scopes: &'v Scopes) -> (&'v Value, bool) {
    match scopes.resolve(value, 0) {
        Value::AndThen(_, rhs) => (rhs, true),
        Value::Either(a, b) => {
            let carries =
                |v: &Value| matches!(scopes.resolve(v, 0), Value::Object(p) if !p.is_empty());
            match (carries(a), carries(b)) {
                (true, false) => (a, true),
                (false, true) => (b, true),
                // Both arms carry keys, or neither does: nothing to single out,
                // so the caller counts it as unreadable.
                _ => (value, true),
            }
        }
        other => (other, false),
    }
}

/// Classify one property value, descending through object and array literals so
/// a nested key is answered too, and reporting the paths under it whose keys are
/// not fully known - see [`classify_object_reporting`].
fn classify_value_reporting(
    value: &Value,
    scopes: &Scopes,
    diag: &mut PresenceDiagnostics,
    depth: usize,
    floor: VariablePresence,
) -> (VariablePresenceNode, Vec<Opaque>) {
    let presence = definedness(value, scopes, 0).presence().weaker(floor);
    let mut node = VariablePresenceNode::leaf(presence);
    let mut opaque: Vec<Opaque> = Vec::new();
    if depth >= MAX_DEPTH {
        return (node, opaque);
    }
    match scopes.resolve(value, 0) {
        Value::Object(props) => {
            let (fields, nested) = classify_object_reporting(props, scopes, diag, depth + 1);
            node.fields = fields;
            opaque.extend(nested);
            // The hook decides what this object serializes to, and `undefined`
            // is one of the things it can return - which drops the key holding
            // it, not only the keys inside it.
            if props.iter().any(|prop| match prop {
                Prop::Key(key, value) => key == "toJSON" && may_be_called(value, scopes, depth),
                _ => false,
            }) {
                withdraw(&mut node);
            }
        }
        Value::Array(items) => {
            // Every element, folded the way two call sites are: the item shape
            // describes all of them, so a key `[{a: !0}, {}]` writes once is a
            // key some element lacks. A list's element is not itself a key, so it
            // gets no verdict of its own - it carries the element's keys.
            let mut fields: Option<SiteTree> = None;
            // An element this pass cannot enumerate may omit any key its readable
            // siblings write, so it withdraws the item verdicts rather than
            // letting them be decided without it. Same rule as an unreadable
            // spread and an unreadable ternary arm.
            let mut unreadable_element = false;
            for element in items {
                let props = match scopes.resolve(element, 0) {
                    Value::Object(props) => props,
                    // `null` is an element this pass CAN read: it carries none
                    // of the item's keys, which is a key the client omits and
                    // not a key nothing is known about. Collapsing the two
                    // would lose the distinction the third state is for.
                    Value::Null => &Vec::new(),
                    _ => {
                        unreadable_element = true;
                        continue;
                    }
                };
                let (here, nested) = classify_object_reporting(props, scopes, diag, depth + 1);
                // An element's own unknowns belong to the element node, which is
                // one step further down the path than this key.
                for mut record in nested {
                    record.path.insert(0, Step::Item);
                    opaque.push(record);
                }
                fields = Some(match fields {
                    Some(acc) => merge_sites(acc, here),
                    None => here,
                });
            }
            if let Some(fields) = fields {
                let mut item = VariablePresenceNode::leaf(VariablePresence::Always);
                item.fields = fields;
                if unreadable_element {
                    withdraw_children(&mut item);
                }
                node.items = Some(Box::new(item));
            }
        }
        // Two objects can reach this key, one per call - a binding written in a
        // branch, or a ternary. Its nested keys are read the way two call sites
        // are: a key only one of them writes is a key the client can omit.
        Value::Either(a, b) => {
            let (left, left_opaque) = classify_value_reporting(a, scopes, diag, depth, floor);
            let (right, right_opaque) = classify_value_reporting(b, scopes, diag, depth, floor);
            let merged = merge_nodes(left, right);
            node.fields = merged.fields;
            node.items = merged.items;
            opaque.extend(left_opaque);
            opaque.extend(right_opaque);
        }
        _ => {}
    }
    (node, opaque)
}

/// Merge two verdicts about one key, keeping the weaker claim and the union of
/// the nested keys.
fn merge_nodes(a: VariablePresenceNode, b: VariablePresenceNode) -> VariablePresenceNode {
    // A key one side carries and the other does not is a key that can be absent,
    // at every level and not only at the top: merging `{input:{a}}` with
    // `{input:{}}` has to leave `input.a` conditional, or the nested field is
    // published as unconditional on the evidence of one writer.
    let mut fields = a.fields;
    let only_in_b: Vec<String> = b
        .fields
        .keys()
        .filter(|k| !fields.contains_key(*k))
        .cloned()
        .collect();
    let only_in_a: Vec<String> = fields
        .keys()
        .filter(|k| !b.fields.contains_key(*k))
        .cloned()
        .collect();
    for (k, v) in b.fields {
        match fields.remove(&k) {
            Some(existing) => fields.insert(k, merge_nodes(existing, v)),
            None => fields.insert(k, v),
        };
    }
    for k in only_in_a.into_iter().chain(only_in_b) {
        if let Some(node) = fields.get_mut(&k) {
            node.presence = node.presence.weaker(VariablePresence::Conditional);
        }
    }
    let items = match (a.items, b.items) {
        (Some(x), Some(y)) => Some(Box::new(merge_nodes(*x, *y))),
        // One side described the element and the other did not. The keys the
        // described side wrote are not established for the list as a whole - the
        // other site's list may carry an element without them - so they are
        // withdrawn while the container itself stays `always`.
        (Some(mut x), None) | (None, Some(mut x)) => {
            withdraw_children(&mut x);
            Some(x)
        }
        (None, None) => None,
    };
    VariablePresenceNode {
        presence: a.presence.weaker(b.presence),
        fields,
        items,
    }
}

/// Merge two call sites' answers.
///
/// A key one site writes and the other does not is a key the client can leave
/// off, so the absence is a verdict rather than a gap - which is what lets a
/// second call site weaken the first.
fn merge_sites(mut a: SiteTree, mut b: SiteTree) -> SiteTree {
    let keys: Vec<String> = a.keys().chain(b.keys()).cloned().collect();
    let mut out = SiteTree::new();
    for key in keys {
        let node = match (a.remove(&key), b.remove(&key)) {
            (Some(l), Some(r)) => merge_nodes(l, r),
            (Some(mut n), None) | (None, Some(mut n)) => {
                n.presence = n.presence.weaker(VariablePresence::Conditional);
                n
            }
            (None, None) => continue,
        };
        out.insert(key, node);
    }
    out
}

/// The names a function body declares with `var`, at any depth inside it.
///
/// JS hoists them to the top of the function with the value `undefined`, so a
/// call that runs before the declaration sees `undefined` and not whatever an
/// enclosing scope binds to the same spelling. Nested functions are not
/// descended into: their `var`s belong to them.
fn hoisted_vars(body: &oxc_ast::ast::FunctionBody) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    collect_hoisted(&body.statements, &mut out, true);
    out
}

fn collect_hoisted(
    statements: &[oxc_ast::ast::Statement],
    out: &mut HashMap<String, Value>,
    top: bool,
) {
    use oxc_ast::ast::Statement as S;
    for stmt in statements {
        match stmt {
            S::VariableDeclaration(decl) => collect_hoisted_declaration(decl, out),
            // A function declaration binds its name for the whole function, and
            // `JSON.stringify` drops a key whose value is a function - so a
            // local `function x(){}` is both a shadow of an outer `x` and a key
            // that does not reach the wire.
            S::FunctionDeclaration(f) => {
                if let Some(id) = &f.id {
                    // Hoisted with its body, not just its name: the binding IS
                    // the function from the top of the scope, so `x || !0` is
                    // the function and its key never reaches the wire.
                    out.insert(id.name.as_str().to_string(), Value::Dropped);
                }
            }
            // A class binds its name for the block that declares it, and its
            // value is a function - a key holding one does not reach the wire
            // either. Taken here only for this scope's own statements: a
            // function body has no block of its own to declare them in, while a
            // class inside a nested one belongs to that block and is bound
            // there. Hoisting those would shadow an outer name of the same
            // spelling for the whole function, which is not where they live.
            S::ClassDeclaration(c) if top => {
                if let Some(id) = &c.id {
                    // Before the declaration runs the name is in its temporal
                    // dead zone, which no key can read; after it, the binding is
                    // the class, and a key holding one is not on the wire. The
                    // second is what a call below the declaration sees.
                    out.insert(id.name.as_str().to_string(), Value::Dropped);
                }
            }
            S::BlockStatement(b) => collect_hoisted(&b.body, out, false),
            S::IfStatement(i) => {
                collect_hoisted(std::slice::from_ref(&i.consequent), out, false);
                if let Some(alt) = &i.alternate {
                    collect_hoisted(std::slice::from_ref(alt), out, false);
                }
            }
            // A loop header declares in the enclosing function, not in the loop:
            // `for (var i ...)` hoists `i` exactly like a `var` on the line above,
            // and missing it lets an outer binding of the same name answer for it.
            S::ForStatement(f) => {
                if let Some(oxc_ast::ast::ForStatementInit::VariableDeclaration(decl)) = &f.init {
                    collect_hoisted_declaration(decl, out);
                }
                collect_hoisted(std::slice::from_ref(&f.body), out, false);
            }
            S::ForInStatement(f) => {
                if let oxc_ast::ast::ForStatementLeft::VariableDeclaration(decl) = &f.left {
                    collect_hoisted_declaration(decl, out);
                }
                collect_hoisted(std::slice::from_ref(&f.body), out, false);
            }
            S::ForOfStatement(f) => {
                if let oxc_ast::ast::ForStatementLeft::VariableDeclaration(decl) = &f.left {
                    collect_hoisted_declaration(decl, out);
                }
                collect_hoisted(std::slice::from_ref(&f.body), out, false);
            }
            S::WhileStatement(w) => collect_hoisted(std::slice::from_ref(&w.body), out, false),
            S::DoWhileStatement(w) => collect_hoisted(std::slice::from_ref(&w.body), out, false),
            S::TryStatement(t) => {
                collect_hoisted(&t.block.body, out, false);
                if let Some(h) = &t.handler {
                    collect_hoisted(&h.body.body, out, false);
                }
                if let Some(f) = &t.finalizer {
                    collect_hoisted(&f.body, out, false);
                }
            }
            S::SwitchStatement(sw) => {
                for case in &sw.cases {
                    collect_hoisted(&case.consequent, out, false);
                }
            }
            S::LabeledStatement(l) => collect_hoisted(std::slice::from_ref(&l.body), out, false),
            _ => {}
        }
    }
}

/// The names a single `var` declaration hoists, wherever it is written.
fn collect_hoisted_declaration(
    decl: &oxc_ast::ast::VariableDeclaration,
    out: &mut HashMap<String, Value>,
) {
    if !decl.kind.is_var() {
        return;
    }
    for d in &decl.declarations {
        for ident in d.id.get_binding_identifiers() {
            out.insert(ident.name.as_str().to_string(), Value::MaybeUndefined);
        }
    }
}

/// The names a block declares with `let`, `const`, `class` or a function
/// declaration, as the `undefined` they hold before the declaration runs.
fn lexical_names(statements: &[oxc_ast::ast::Statement]) -> HashMap<String, Value> {
    use oxc_ast::ast::Statement as S;
    let mut out = HashMap::new();
    for stmt in statements {
        match stmt {
            S::VariableDeclaration(decl) if !decl.kind.is_var() => {
                for d in &decl.declarations {
                    for ident in d.id.get_binding_identifiers() {
                        out.insert(ident.name.as_str().to_string(), Value::MaybeUndefined);
                    }
                }
            }
            S::ClassDeclaration(c) => {
                if let Some(id) = &c.id {
                    out.insert(id.name.as_str().to_string(), Value::MaybeUndefined);
                }
            }
            S::FunctionDeclaration(f) => {
                if let Some(id) = &f.id {
                    out.insert(id.name.as_str().to_string(), Value::MaybeUndefined);
                }
            }
            _ => {}
        }
    }
    out
}

/// The module's own top-level `var`/`let`/`const` bindings./// The module's own top-level `var`/`let`/`const` bindings.
///
/// Only that level: a name declared inside one function says nothing about the
/// same spelling inside another, and the minifier reuses single letters
/// everywhere. Both shapes are read, the bare program body and the body of a
/// `__d("Name", deps, factory)` factory, since a WA module is the latter and the
/// unit tests exercise the former.
fn hoist_module_bindings(
    program: &oxc_ast::ast::Program,
) -> (HashMap<String, Value>, HashMap<String, Value>) {
    let mut out = HashMap::new();
    let mut rewritten = HashMap::new();
    collect_declarations(&program.body, &mut out);
    collect_module_writes(&program.body, &out, &mut rewritten);
    for stmt in &program.body {
        let oxc_ast::ast::Statement::ExpressionStatement(es) = stmt else {
            continue;
        };
        let Some(call) = wa_oxc::as_call(&es.expression) else {
            continue;
        };
        if wa_oxc::as_identifier(&call.callee) != Some(wa_oxc::DEFINE_FN) {
            continue;
        }
        for arg in &call.arguments {
            if let Some(Expression::FunctionExpression(f)) = arg.as_expression()
                && let Some(body) = &f.body
            {
                collect_declarations(&body.statements, &mut out);
                collect_module_writes(&body.statements, &out, &mut rewritten);
            }
        }
    }
    (out, rewritten)
}

/// Module-level writes to those bindings, joined with what they were declared
/// with.
///
/// A closure resolves its free names when it RUNS, and a module's own
/// initialization runs first: `var x = !0; function f(){…x…} x = void 0;` calls
/// `f` with `x` at `undefined`. Reading the declaration alone published the
/// value the name never has by the time the call happens. Only statements of the
/// module itself - a function body is a later call, not initialization.
fn collect_module_writes(
    statements: &[oxc_ast::ast::Statement],
    declared: &HashMap<String, Value>,
    out: &mut HashMap<String, Value>,
) {
    for stmt in statements {
        let oxc_ast::ast::Statement::ExpressionStatement(es) = stmt else {
            continue;
        };
        // `x = void 0, e = f;` is one statement and two writes: the minifier
        // writes initialization as a comma expression as readily as as a series
        // of statements.
        let expressions: Vec<&Expression> = match &es.expression {
            Expression::SequenceExpression(seq) => seq.expressions.iter().collect(),
            other => vec![other],
        };
        for expression in expressions {
            let Expression::AssignmentExpression(a) = expression else {
                continue;
            };
            let Some(name) = wa_oxc::assignment_target_name(&a.left) else {
                continue;
            };
            let Some(prior) = out.get(name).or_else(|| declared.get(name)) else {
                continue;
            };
            let joined = Value::Either(Box::new(prior.clone()), Box::new(assignment_value(a, 0)));
            out.insert(name.to_string(), joined);
        }
    }
}

fn collect_declarations(statements: &[oxc_ast::ast::Statement], out: &mut HashMap<String, Value>) {
    for stmt in statements {
        let oxc_ast::ast::Statement::VariableDeclaration(decl) = stmt else {
            continue;
        };
        for d in &decl.declarations {
            if let Some(name) = d.id.get_identifier_name() {
                let value = match d.init.as_ref() {
                    Some(init) => convert(init, 0),
                    None => Value::MaybeUndefined,
                };
                out.insert(name.as_str().to_string(), value);
            }
        }
    }
}

/// Every name an object or array assignment pattern writes: `({x} = opts)`,
/// `[a, b] = pair`. `None` when the target is not a pattern.
fn destructured_assignment_names(target: &oxc_ast::ast::AssignmentTarget) -> Option<Vec<String>> {
    use oxc_ast::ast::AssignmentTarget as T;
    let pattern = match target {
        T::ObjectAssignmentTarget(_) | T::ArrayAssignmentTarget(_) => target,
        _ => return None,
    };
    let mut names = Vec::new();
    collect_assignment_target_names(pattern, &mut names);
    Some(names)
}

fn collect_assignment_target_names(target: &oxc_ast::ast::AssignmentTarget, out: &mut Vec<String>) {
    use oxc_ast::ast::{
        AssignmentTarget as T, AssignmentTargetMaybeDefault as D, AssignmentTargetProperty as P,
    };
    match target {
        T::AssignmentTargetIdentifier(id) => out.push(id.name.as_str().to_string()),
        T::ObjectAssignmentTarget(o) => {
            for property in &o.properties {
                match property {
                    P::AssignmentTargetPropertyIdentifier(id) => {
                        out.push(id.binding.name.as_str().to_string());
                    }
                    P::AssignmentTargetPropertyProperty(p) => match &p.binding {
                        D::AssignmentTargetWithDefault(d) => {
                            collect_assignment_target_names(&d.binding, out);
                        }
                        other => {
                            if let Some(target) = other.as_assignment_target() {
                                collect_assignment_target_names(target, out);
                            }
                        }
                    },
                }
            }
            if let Some(rest) = &o.rest {
                collect_assignment_target_names(&rest.target, out);
            }
        }
        T::ArrayAssignmentTarget(a) => {
            for element in &a.elements {
                let Some(element) = element.as_assignment_target_maybe_default() else {
                    continue;
                };
                match element {
                    D::AssignmentTargetWithDefault(d) => {
                        collect_assignment_target_names(&d.binding, out);
                    }
                    other => {
                        if let Some(target) = other.as_assignment_target() {
                            collect_assignment_target_names(target, out);
                        }
                    }
                }
            }
            if let Some(rest) = &a.rest {
                collect_assignment_target_names(&rest.target, out);
            }
        }
        _ => {}
    }
}

/// The name a member assignment writes through/// The name a member assignment writes through: `v.a.b = x` is a write to `v`.
fn member_assignment_base<'b, 'a>(
    target: &'b oxc_ast::ast::AssignmentTarget<'a>,
) -> Option<&'b str> {
    use oxc_ast::ast::{AssignmentTarget as T, Expression as E};
    let mut expr = match target {
        T::StaticMemberExpression(m) => &m.object,
        T::ComputedMemberExpression(m) => &m.object,
        T::PrivateFieldExpression(m) => &m.object,
        _ => return None,
    };
    loop {
        match expr {
            E::Identifier(id) => return Some(id.name.as_str()),
            E::StaticMemberExpression(m) => expr = &m.object,
            E::ComputedMemberExpression(m) => expr = &m.object,
            E::PrivateFieldExpression(m) => expr = &m.object,
            E::ParenthesizedExpression(p) => expr = &p.expression,
            _ => return None,
        }
    }
}

/// A value with its bindings read now rather than later: the same value, with
/// every `Ref` replaced by what it holds at this point.
fn settle(value: &Value, scopes: &Scopes, depth: usize) -> Value {
    if depth >= MAX_DEPTH {
        return value.clone();
    }
    let next = depth + 1;
    match value {
        Value::Ref(name) => match scopes.lookup(name) {
            Some(bound) => settle(&bound.clone(), scopes, next),
            None => value.clone(),
        },
        Value::Object(props) => Value::Object(
            props
                .iter()
                .map(|prop| match prop {
                    Prop::Key(key, inner) => Prop::Key(key.clone(), settle(inner, scopes, next)),
                    Prop::Spread(inner) => Prop::Spread(settle(inner, scopes, next)),
                    Prop::Unreadable => Prop::Unreadable,
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| settle(item, scopes, next))
                .collect(),
        ),
        Value::OrElse(a, b) => Value::OrElse(
            Box::new(settle(a, scopes, next)),
            Box::new(settle(b, scopes, next)),
        ),
        Value::Coalesce(a, b) => Value::Coalesce(
            Box::new(settle(a, scopes, next)),
            Box::new(settle(b, scopes, next)),
        ),
        Value::AndThen(a, b) => Value::AndThen(
            Box::new(settle(a, scopes, next)),
            Box::new(settle(b, scopes, next)),
        ),
        Value::Either(a, b) => Value::Either(
            Box::new(settle(a, scopes, next)),
            Box::new(settle(b, scopes, next)),
        ),
        other => other.clone(),
    }
}

/// Whether a literal is falsy/// Whether a literal is falsy, when the expression IS a literal: `Some(true)`
/// for `!1`, `0`, `""`, `null`, `void 0`, `Some(false)` for a literal that is
/// not, and `None` for anything whose truthiness this pass does not decide.
fn falsy_literal(expr: &Expression) -> Option<bool> {
    match expr {
        Expression::BooleanLiteral(b) => Some(!b.value),
        Expression::NullLiteral(_) => Some(true),
        Expression::NumericLiteral(n) => Some(n.value == 0.0),
        Expression::StringLiteral(s) => Some(s.value.is_empty()),
        Expression::ParenthesizedExpression(p) => falsy_literal(&p.expression),
        // `!0` and `!1`, which is how the minifier writes the booleans.
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
            falsy_literal(&u.argument).map(|falsy| !falsy)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::Void => Some(true),
        _ => None,
    }
}

/// Whether an expression IS `null`, `undefined` or `void 0`, spelled out at the
/// call rather than reached through a binding. A property read that happens to
/// be undefined at run time is not this: it is a value this pass cannot read.
/// Whether a literal is nullish, when the expression IS a literal: `Some(true)`
/// for `null` and `void 0`, `Some(false)` for a literal that is neither, and
/// `None` for anything whose nullishness this pass does not decide. The
/// counterpart of [`falsy_literal`] for `??`, which asks a different question of
/// its left operand than `||` does.
fn nullish_literal(expr: &Expression) -> Option<bool> {
    match expr {
        Expression::NullLiteral(_) => Some(true),
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::Void => Some(true),
        Expression::Identifier(id) if id.name.as_str() == "undefined" => None,
        Expression::BooleanLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::TemplateLiteral(_)
        | Expression::ObjectExpression(_)
        | Expression::ArrayExpression(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_)
        | Expression::ClassExpression(_) => Some(false),
        Expression::ParenthesizedExpression(p) => nullish_literal(&p.expression),
        _ => None,
    }
}

/// Whether a value could be a function, which is the only thing
/// `JSON.stringify` calls a `toJSON` for. Anything this pass has not resolved
/// could be one.
fn may_be_called(value: &Value, scopes: &Scopes, depth: usize) -> bool {
    if depth >= MAX_DEPTH {
        return true;
    }
    let next = depth + 1;
    match scopes.resolve(value, 0) {
        Value::Defined | Value::Truthy | Value::Null | Value::Object(_) | Value::Array(_) => false,
        Value::Either(a, b)
        | Value::OrElse(a, b)
        | Value::Coalesce(a, b)
        | Value::AndThen(a, b) => may_be_called(a, scopes, next) || may_be_called(b, scopes, next),
        _ => true,
    }
}

/// Whether a statement always ends the path it is on, so the code written after
/// it does not run with what it wrote.
///
/// A `throw` as much as a `return`: the statements below the `if` are not on the
/// throwing arm. An enclosing handler still sees those writes, because the watch
/// a `try` opens records them where they are made and not where the arm ends.
fn never_falls_through(stmt: &oxc_ast::ast::Statement) -> bool {
    match stmt {
        oxc_ast::ast::Statement::ReturnStatement(_)
        | oxc_ast::ast::Statement::ThrowStatement(_) => true,
        oxc_ast::ast::Statement::BlockStatement(b) => {
            b.body.last().is_some_and(never_falls_through)
        }
        oxc_ast::ast::Statement::IfStatement(i) => {
            never_falls_through(&i.consequent)
                && i.alternate
                    .as_ref()
                    .is_some_and(|arm| never_falls_through(arm))
        }
        _ => false,
    }
}

/// Whether an expression IS the empty list, parentheses and all: `for (const x
/// of [])` runs its body no times, and `([])` is the same list.
fn empty_list(expr: &Expression) -> bool {
    match expr {
        Expression::ArrayExpression(array) => array.elements.is_empty(),
        Expression::ParenthesizedExpression(inner) => empty_list(&inner.expression),
        _ => false,
    }
}

/// Whether a statement always ends the loop it is written in, so the update
/// between iterations never runs. A `continue` does not: it is the jump TO the
/// update, which is what separates it from a `break` here.
fn leaves_the_loop(stmt: &oxc_ast::ast::Statement, own_label: Option<&str>) -> bool {
    match stmt {
        oxc_ast::ast::Statement::BreakStatement(_)
        | oxc_ast::ast::Statement::ReturnStatement(_)
        | oxc_ast::ast::Statement::ThrowStatement(_) => true,
        // `continue outer` from a loop written inside `outer` ends this one and
        // goes to the update of that one. Named for this loop, or unnamed, it is
        // the ordinary `continue` that runs this update.
        oxc_ast::ast::Statement::ContinueStatement(c) => c
            .label
            .as_ref()
            .is_some_and(|label| Some(label.name.as_str()) != own_label),
        oxc_ast::ast::Statement::BlockStatement(b) => b
            .body
            .last()
            .is_some_and(|last| leaves_the_loop(last, own_label)),
        oxc_ast::ast::Statement::IfStatement(i) => {
            leaves_the_loop(&i.consequent, own_label)
                && i.alternate
                    .as_ref()
                    .is_some_and(|arm| leaves_the_loop(arm, own_label))
        }
        _ => false,
    }
}

/// Whether a statement always leaves the statement enclosing it: the `break`
/// that ends a `switch` case, and every other abrupt completion. A case ending
/// in one is a case the one above it does not fall into.
fn always_leaves(stmt: &oxc_ast::ast::Statement) -> bool {
    match stmt {
        oxc_ast::ast::Statement::BreakStatement(_)
        | oxc_ast::ast::Statement::ContinueStatement(_)
        | oxc_ast::ast::Statement::ReturnStatement(_)
        | oxc_ast::ast::Statement::ThrowStatement(_) => true,
        oxc_ast::ast::Statement::BlockStatement(b) => b.body.last().is_some_and(always_leaves),
        // With both arms leaving there is no path around the statement, so what
        // is written after it is code the client never runs.
        oxc_ast::ast::Statement::IfStatement(i) => {
            always_leaves(&i.consequent)
                && i.alternate.as_ref().is_some_and(|arm| always_leaves(arm))
        }
        _ => false,
    }
}

/// `null` and `void x`: the two spellings of a nullish value that no binding
/// can turn into something else. `undefined` is a name like any other and is
/// judged where there is a scope to judge it in.
fn nullish_sentinel(expr: &Expression) -> bool {
    match expr {
        Expression::NullLiteral(_) => true,
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::Void,
        Expression::ParenthesizedExpression(p) => nullish_sentinel(&p.expression),
        _ => false,
    }
}

/// What a test is worth when it is written as a literal, and `None` when it is
/// anything this pass would have to run to know. `!0` and `!1` are how the
/// minifier spells the booleans.
fn static_truth(expr: &Expression) -> Option<bool> {
    match expr {
        Expression::BooleanLiteral(b) => Some(b.value),
        Expression::NumericLiteral(n) => Some(n.value != 0.0),
        // Zero is the one falsy bigint, and `0n`, `0_0n` and `0x0n` are all of
        // it: the digits are what decides, not the spelling.
        // Zero is the one falsy bigint. The parser hands back the digits in base
        // ten with the separators taken out, so `0n`, `0x0n` and `0b0n` are all
        // the same "0" and no spelling has to be read here.
        Expression::BigIntLiteral(b) => Some(b.value != "0"),
        Expression::StringLiteral(s) => Some(!s.value.is_empty()),
        Expression::NullLiteral(_) => Some(false),
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::LogicalNot => static_truth(&u.argument).map(|truth| !truth),
            UnaryOperator::Void => Some(false),
            _ => None,
        },
        Expression::ParenthesizedExpression(p) => static_truth(&p.expression),
        _ => None,
    }
}

/// Whether spreading this expression writes no key at all. A nullish source is
/// ignored by object spread, and a boolean or a number carries no enumerable own
/// property to copy. Not a string: `{..."ab"}` writes `0` and `1`.
fn spreads_nothing(expr: &Expression) -> bool {
    match expr {
        Expression::BooleanLiteral(_) | Expression::NumericLiteral(_) => true,
        Expression::BigIntLiteral(_) => true,
        // `!0` and `!1` are how the minifier writes the booleans, and `-1` is a
        // number however it is spelled.
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::LogicalNot => true,
            UnaryOperator::UnaryNegation | UnaryOperator::UnaryPlus => spreads_nothing(&u.argument),
            _ => nullish_sentinel(expr),
        },
        Expression::ParenthesizedExpression(p) => spreads_nothing(&p.expression),
        _ => nullish_sentinel(expr),
    }
}

fn is_nullish_literal(expr: &Expression) -> bool {
    match expr {
        Expression::NullLiteral(_) => true,
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::Void,
        Expression::ParenthesizedExpression(p) => is_nullish_literal(&p.expression),
        _ => false,
    }
}

/// The binding a member expression reads through and the static path from it:
/// `v.order.jid` gives `("v", ["order", "jid"])`. `None` for a computed key or
/// anything but a plain binding at the root.
/// Whether a call's callee IS a function written at the call: the immediately
/// invoked expression, whose body runs exactly once, where it stands.
fn invoked_directly(callee: &Expression) -> bool {
    match callee {
        // A generator body does not run at the call at all - it waits for
        // `next()` - so it keeps the branch a function definition otherwise sits
        // behind. An async body does run, synchronously, until its first
        // `await`; where it stops is `suspends` below.
        Expression::FunctionExpression(f) => !f.generator,
        Expression::ArrowFunctionExpression(_) => true,
        Expression::ParenthesizedExpression(p) => invoked_directly(&p.expression),
        _ => false,
    }
}

/// Looks for the `await` that suspends the async body a node is written in. A
/// nested function carries its own suspension and not this one's, so its body is
/// not searched.
struct Awaits {
    found: bool,
}

impl<'a> Visit<'a> for Awaits {
    fn visit_await_expression(&mut self, _expr: &oxc_ast::ast::AwaitExpression<'a>) {
        self.found = true;
    }
    fn visit_for_of_statement(&mut self, stmt: &oxc_ast::ast::ForOfStatement<'a>) {
        // `for await (const t of s)` awaits each step of the iteration.
        self.found |= stmt.r#await;
        walk::walk_for_of_statement(self, stmt);
    }
    fn visit_function(
        &mut self,
        _func: &oxc_ast::ast::Function<'a>,
        _flags: oxc_syntax::scope::ScopeFlags,
    ) {
    }
    fn visit_arrow_function_expression(
        &mut self,
        _func: &oxc_ast::ast::ArrowFunctionExpression<'a>,
    ) {
    }
}

/// Whether a statement suspends the async body it is written in: the first
/// `await` is where the call stops running it and returns.
fn suspends_here(statement: &oxc_ast::ast::Statement) -> bool {
    let mut awaits = Awaits { found: false };
    awaits.visit_statement(statement);
    awaits.found
}

/// The names an argument hands to a body this pass does not read: the argument
/// itself when it is one, and any name nested inside an object or array literal
/// built around it, at any depth. `mutate({value: v})` reaches `v` as surely as
/// `mutate(v)` does.
fn handed_over(expr: &Expression) -> Vec<String> {
    let mut out = Vec::new();
    collect_handed_over(expr, &mut out, 0);
    out
}

fn collect_handed_over(expr: &Expression, out: &mut Vec<String>, depth: usize) {
    if depth >= MAX_DEPTH {
        return;
    }
    let next = depth + 1;
    match expr {
        Expression::ObjectExpression(object) => {
            for property in &object.properties {
                match property {
                    ObjectPropertyKind::ObjectProperty(p) => {
                        collect_handed_over(&p.value, out, next)
                    }
                    // A method body is not walked for handed-over names: a
                    // function-valued property fell into the catch-all below.
                    ObjectPropertyKind::MethodProperty(_) => {}
                    ObjectPropertyKind::SpreadProperty(s) => {
                        collect_handed_over(&s.argument, out, next)
                    }
                }
            }
        }
        Expression::ArrayExpression(array) => {
            for element in &array.elements {
                if let Some(expression) = element.as_expression() {
                    collect_handed_over(expression, out, next);
                }
            }
        }
        Expression::ParenthesizedExpression(p) => collect_handed_over(&p.expression, out, next),
        Expression::Identifier(id) => out.push(id.name.as_str().to_string()),
        other => {
            if let Some((base, _)) = member_path(other) {
                out.push(base.to_string());
            }
        }
    }
}

/// Whether an operation handle was handed to this module rather than required by
/// it: a parameter, or a name nothing here writes. One `.graphql` dependency says
/// what this module requires and nothing about what a caller passes in, so such a
/// handle is not this operation's by elimination.
fn reads_a_property(expr: &Expression) -> bool {
    match expr {
        Expression::StaticMemberExpression(_)
        | Expression::ComputedMemberExpression(_)
        | Expression::PrivateFieldExpression(_) => true,
        Expression::ChainExpression(_) => true,
        Expression::ParenthesizedExpression(p) => reads_a_property(&p.expression),
        // Any branch the handle can come down: `e.handle || s` sends the
        // property read whenever it is there, and `t ? e.handle : s` on the
        // path where `t` holds. One arm out of a module is enough.
        Expression::LogicalExpression(l) => reads_a_property(&l.left) || reads_a_property(&l.right),
        Expression::ConditionalExpression(c) => {
            reads_a_property(&c.consequent) || reads_a_property(&c.alternate)
        }
        // A comma expression IS its last operand, and an assignment is its
        // right side: `h = e.handle` hands the call the property read.
        Expression::SequenceExpression(s) => s.expressions.last().is_some_and(reads_a_property),
        // `h ||= s` yields what `h` already held whenever that is truthy, so a
        // member on the left is as much a possible handle as the right side is.
        Expression::AssignmentExpression(a) => {
            (a.operator.is_logical() && a.left.as_member_expression().is_some())
                || reads_a_property(&a.right)
        }
        _ => false,
    }
}

fn handed_in(call: &CallExpression, handle: &Value, scopes: &Scopes) -> bool {
    // `fetchQuery(t.handle, …)` reads the handle off something the module was
    // given, and a property read is not a require this module wrote: whatever
    // it names, one `.graphql` dependency is no evidence about it. Read from the
    // expression, because by the time it is a value a property read and a
    // binding nothing wrote are the same "may be undefined".
    let reads_a_property = call
        .arguments
        .first()
        .and_then(Argument::as_expression)
        .is_some_and(reads_a_property);
    reads_a_property || supplied_from_outside(handle, scopes)
}

fn supplied_from_outside(handle: &Value, scopes: &Scopes) -> bool {
    supplied_from_outside_at(handle, scopes, 0)
}

fn supplied_from_outside_at(handle: &Value, scopes: &Scopes, depth: usize) -> bool {
    // A handle this pass cannot finish reading is one it cannot vouch for.
    if depth >= MAX_DEPTH {
        return true;
    }
    let next = depth + 1;
    match scopes.resolve(handle, 0) {
        // Neither a parameter nor a property read is a handle the module can be
        // shown to require, and `var h = e.handle` carries the read into the
        // binding. A name nothing wrote is not one of those: the memoised
        // require reads as that on the arm taken before it is filled.
        Value::Given | Value::Read => true,
        // A call hands back whatever it chose. A require of THIS operation's
        // module is read by name, before the question is ever asked, so
        // everything that reaches here is a call naming another module or
        // naming nothing - `select(t, n("X.graphql"))`, `select("foo")`,
        // `select("Other.graphql")` - and one `.graphql` dependency says what
        // the module REQUIRES, not what a helper hands back.
        Value::Call(_) => true,
        // `fetchQuery(e || s, …)` sends the parameter whenever the caller
        // passed one, so a handle from outside on either side is a handle from
        // outside. The memoised require the minifier writes - `e !== void 0 ? e
        // : e = n("X.graphql")` - is not one of those: neither arm came from a
        // caller, and the undefined one is the memo slot before it is filled.
        Value::OrElse(a, b)
        | Value::Coalesce(a, b)
        | Value::AndThen(a, b)
        | Value::Either(a, b) => {
            supplied_from_outside_at(a, scopes, next) || supplied_from_outside_at(b, scopes, next)
        }
        _ => false,
    }
}

/// What one argument of a direct call hands its parameter: the value it settled
/// to, or nothing at all when it is written `void 0`, which a default replaces
/// the same way it replaces an argument that was never passed. `null` is not one
/// of those: a default does not stand in for it.
fn argument_value(argument: &Argument, scopes: &Scopes, settled: Option<Value>) -> Option<Value> {
    let expression = argument.as_expression()?;
    // `f((void 0))` passes exactly what `f(void 0)` does: the parentheses are
    // in the tree and are not part of the value.
    let mut expression = expression;
    while let Expression::ParenthesizedExpression(inner) = expression {
        expression = &inner.expression;
    }
    let undefined = match expression {
        Expression::Identifier(id) if id.name.as_str() == "undefined" => {
            scopes.lookup("undefined").is_none()
        }
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::Void,
        _ => false,
    };
    match undefined {
        true => None,
        false => settled.or(Some(Value::Unjudged)),
    }
}

/// Whether an expression only DEFINES a function: building it runs no body, so
/// what the body writes is not something the code beside it has seen. A class is
/// one too, through the methods it carries.
/// The expression a class element's computed name is written as, which the class
/// definition evaluates in source order: `class { [x = void 0]() {} }` runs the
/// write where the class stands.
fn computed_key<'b, 'a>(element: &'b oxc_ast::ast::ClassElement<'a>) -> Option<&'b Expression<'a>> {
    use oxc_ast::ast::ClassElement as E;
    match element {
        E::MethodDefinition(method) if method.key.is_computed() => method.key.as_expression(),
        E::PropertyDefinition(property) if property.key.is_computed() => {
            property.key.as_expression()
        }
        E::AccessorProperty(property) if property.key.is_computed() => property.key.as_expression(),
        _ => None,
    }
}

fn defines_a_function(expr: &Expression) -> bool {
    // Not a class: its static blocks and static field initializers run where the
    // class is written, so what they leave behind IS something the property
    // beside it sees.
    matches!(
        expr,
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
    )
}

/// Whether an expression is reached through an optional link, so the call it is
/// the callee of may never happen: `t?.m(…)` runs nothing when `t` is nullish.
fn optional_link(expr: &Expression) -> bool {
    match expr {
        Expression::StaticMemberExpression(m) => m.optional || optional_link(&m.object),
        Expression::ComputedMemberExpression(m) => m.optional || optional_link(&m.object),
        Expression::PrivateFieldExpression(m) => m.optional || optional_link(&m.object),
        Expression::ParenthesizedExpression(p) => optional_link(&p.expression),
        Expression::ChainExpression(_) => true,
        _ => false,
    }
}

/// The name a method is called on, when it is a plain identifier: the receiver
/// of `v.clear()`.
fn callee_receiver<'b, 'a>(callee: &'b Expression<'a>) -> Option<&'b str> {
    let object = match callee {
        Expression::StaticMemberExpression(m) => &m.object,
        Expression::ComputedMemberExpression(m) => &m.object,
        Expression::ParenthesizedExpression(p) => return callee_receiver(&p.expression),
        _ => return None,
    };
    match object {
        Expression::Identifier(id) => Some(id.name.as_str()),
        _ => None,
    }
}

fn member_path<'b, 'a>(expr: &'b Expression<'a>) -> Option<(&'b str, Vec<String>)> {
    let (current, key) = match expr {
        Expression::StaticMemberExpression(member) => {
            (&member.object, member.property.name.as_str().to_string())
        }
        // `v["a"]` names the same key `v.a` does: the minifier writes both, and
        // a literal subscript is as readable as a dot.
        Expression::ComputedMemberExpression(member) => {
            (&member.object, literal_key(&member.expression)?)
        }
        _ => return None,
    };
    let mut path = vec![key];
    let base = base_of(current, &mut path)?;
    path.reverse();
    Some((base, path))
}

/// The same as [`member_path`] for a member read through an optional chain:
/// `v?.a` and `v?.["a"]` name the key `v.a` names.
fn optional_member_path<'b, 'a>(expr: &'b Expression<'a>) -> Option<(&'b str, Vec<String>)> {
    let Expression::ChainExpression(chain) = expr else {
        return None;
    };
    let member = chain.expression.member_expression()?;
    let mut path = vec![member.static_property_name()?.as_str()?.to_string()];
    let base = base_of(member.object(), &mut path)?;
    path.reverse();
    Some((base, path))
}

/// The name an optional member chain starts from, for a key this pass cannot
/// read: `delete v?.[k]` takes off one of the keys `v` holds.
fn optional_member_base<'b, 'a>(expr: &'b Expression<'a>) -> Option<&'b str> {
    let Expression::ChainExpression(chain) = expr else {
        return None;
    };
    member_base(chain.expression.member_expression()?.object())
}

/// Walk up a member chain, pushing each key it reads through, to the name the
/// whole path starts from. The keys come out innermost first, which is why the
/// callers reverse them.
fn base_of<'b, 'a>(expr: &'b Expression<'a>, path: &mut Vec<String>) -> Option<&'b str> {
    let mut current = expr;
    loop {
        match current {
            Expression::Identifier(id) => return Some(id.name.as_str()),
            Expression::StaticMemberExpression(m) => {
                path.push(m.property.name.as_str().to_string());
                current = &m.object;
            }
            Expression::ComputedMemberExpression(m) => {
                path.push(literal_key(&m.expression)?);
                current = &m.object;
            }
            Expression::ParenthesizedExpression(p) => current = &p.expression,
            _ => return None,
        }
    }
}

/// The key a subscript names, when it is written as a literal: `v["a"]` and
/// `v[0]`. Anything computed at run time names a key this pass cannot read.
fn literal_key(expr: &Expression) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => Some(s.value.as_str()?.to_string()),
        // A number names a key by the string JS turns it into, and the two
        // languages do not spell every number alike (`1e21` is
        // `"1000000000000000000000"` here and `"1e+21"` there). Only whole
        // numbers small enough for both to write the same digits.
        Expression::NumericLiteral(n) => {
            // Up to 2^53 an integer is exact in both languages and JS writes
            // it in full decimal, which is the same digits Rust writes.
            let whole = n.value.fract() == 0.0 && n.value.abs() <= 9007199254740992.0;
            whole.then(|| format!("{}", n.value as i64))
        }
        Expression::ParenthesizedExpression(p) => literal_key(&p.expression),
        _ => None,
    }
}

/// The name a member expression reads through, whether or not the keys after it
/// are readable: `v[k].x` gives `v`. What that key IS may be unknown, and then
/// the object it belongs to stops being evidence.
fn member_base<'b, 'a>(expr: &'b Expression<'a>) -> Option<&'b str> {
    let mut current = expr;
    loop {
        match current {
            Expression::Identifier(id) => return Some(id.name.as_str()),
            Expression::StaticMemberExpression(m) => current = &m.object,
            Expression::ComputedMemberExpression(m) => current = &m.object,
            Expression::ParenthesizedExpression(p) => current = &p.expression,
            _ => return None,
        }
    }
}

/// The static property path a member assignment writes, from the binding
/// outward: `v.order.jid = x` gives `["order", "jid"]`. `None` for a computed
/// key, which names nothing this pass can publish.
fn static_path(target: &oxc_ast::ast::AssignmentTarget) -> Option<Vec<String>> {
    use oxc_ast::ast::{AssignmentTarget as T, Expression as E};
    let T::StaticMemberExpression(member) = target else {
        return None;
    };
    let mut path = vec![member.property.name.as_str().to_string()];
    let mut expr = &member.object;
    loop {
        match expr {
            E::Identifier(_) => {
                path.reverse();
                return Some(path);
            }
            E::StaticMemberExpression(m) => {
                path.push(m.property.name.as_str().to_string());
                expr = &m.object;
            }
            E::ParenthesizedExpression(p) => expr = &p.expression,
            _ => return None,
        }
    }
}

/// The recovered object with `path` written to `written`, or `None` when the
/// path does not run through objects this pass read - in which case the caller
/// has to stop treating the binding as evidence.
/// The value a path reads to inside a recovered object, when every step of it
/// is a key the object carries.
fn key_value(value: &Value, path: &[String], scopes: &Scopes, depth: usize) -> Option<Value> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let Value::Object(props) = scopes.resolve(value, 0) else {
        return None;
    };
    let (key, rest) = path.split_first()?;
    let inner = props.iter().rev().find_map(|prop| match prop {
        Prop::Key(k, inner) if k == key => Some(inner),
        _ => None,
    })?;
    match rest.is_empty() {
        true => Some(inner.clone()),
        false => key_value(inner, rest, scopes, depth + 1),
    }
}

fn write_key(
    value: &Value,
    path: &[String],
    written: Value,
    scopes: &Scopes,
    depth: usize,
) -> Option<Value> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let Value::Object(props) = scopes.resolve(value, 0) else {
        return None;
    };
    let (key, rest) = path.split_first()?;
    let mut out: Vec<Prop> = Vec::with_capacity(props.len() + 1);
    let mut wrote = false;
    for prop in props {
        match prop {
            Prop::Key(k, inner) if k == key => {
                let value = if rest.is_empty() {
                    written.clone()
                } else {
                    write_key(inner, rest, written.clone(), scopes, depth + 1)?
                };
                out.push(Prop::Key(k.clone(), value));
                wrote = true;
            }
            other => out.push(other.clone()),
        }
    }
    if !wrote {
        // A key the literal never wrote, added here. Only the last step of the
        // path can be one: a write through a key the object does not carry is a
        // write to an object this pass never read.
        if !rest.is_empty() {
            return None;
        }
        out.push(Prop::Key(key.clone(), written));
    }
    Some(Value::Object(out))
}

/// What an assignment expression evaluates to, which is also what the name it
/// writes holds afterwards.
/// The value a logical assignment can carry over from the binding it writes.
///
/// A plain one: what a body read twice leaves has to be what reading it once
/// leaves, or a loop never settles. A value already built from branches grows
/// with every pass, so those keep the older reading, where the left side of the
/// assignment is simply unknown.
fn carried(before: Value) -> Value {
    match before {
        Value::OrElse(_, _)
        | Value::Coalesce(_, _)
        | Value::AndThen(_, _)
        | Value::Either(_, _) => Value::MaybeUndefined,
        other => other,
    }
}

fn logical_value(a: &oxc_ast::ast::AssignmentExpression, before: Value, depth: usize) -> Value {
    let right = convert(&a.right, depth);
    let (before, right) = (Box::new(before), Box::new(right));
    match a.operator {
        AssignmentOperator::LogicalAnd => Value::AndThen(before, right),
        AssignmentOperator::LogicalOr => Value::OrElse(before, right),
        AssignmentOperator::LogicalNullish => Value::Coalesce(before, right),
        _ => assignment_value(a, depth),
    }
}

fn assignment_value(a: &oxc_ast::ast::AssignmentExpression, depth: usize) -> Value {
    match a.operator {
        // A logical assignment can yield the LEFT side without ever evaluating
        // the right: `x &&= !0` is `undefined` when `x` is. Only a plain `=`
        // (or an arithmetic compound, which yields a primitive) is its right side.
        AssignmentOperator::LogicalAnd => Value::AndThen(
            Box::new(Value::MaybeUndefined),
            Box::new(convert(&a.right, depth)),
        ),
        AssignmentOperator::LogicalOr => Value::OrElse(
            Box::new(Value::MaybeUndefined),
            Box::new(convert(&a.right, depth)),
        ),
        AssignmentOperator::LogicalNullish => Value::Coalesce(
            Box::new(Value::MaybeUndefined),
            Box::new(convert(&a.right, depth)),
        ),
        // A plain `=` evaluates to its right side. An arithmetic or bitwise
        // compound assignment evaluates to the computed primitive instead,
        // which is defined whatever the operand was - `x += y` is a number
        // or a string even when `y` is `undefined` (`NaN` serializes as
        // `null`, with the key still there).
        AssignmentOperator::Assign => convert(&a.right, depth),
        _ => Value::Defined,
    }
}

/// The assigned side of a memoising ternary: one branch reads a binding, the
/// other assigns it, so the whole expression evaluates to what is assigned.
fn memoised<'a>(cond: &'a oxc_ast::ast::ConditionalExpression<'a>) -> Option<&'a Expression<'a>> {
    // Which arm the test sends the already-written binding down. Without this
    // the shape alone is not enough: `flag ? x : x = !0` also reads a binding on
    // one side and writes it on the other, and on the `flag` path it is
    // `undefined` - the opposite of what a memoised require guarantees.
    let (guarded, read_arm_is_consequent) = nullish_guard(&cond.test)?;
    let (read, write) = if read_arm_is_consequent {
        (&cond.consequent, &cond.alternate)
    } else {
        (&cond.alternate, &cond.consequent)
    };
    let Expression::Identifier(id) = read else {
        return None;
    };
    let Expression::AssignmentExpression(a) = write else {
        return None;
    };
    (id.name.as_str() == guarded
        && a.operator == AssignmentOperator::Assign
        && wa_oxc::assignment_target_name(&a.left) == Some(guarded))
    .then_some(&a.right)
}

/// A test that asks whether one binding is already there: the name it asks
/// about, and whether the consequent is the arm on which it IS. `e !== void 0`
/// and `e != null` put it in the consequent; `e === void 0` and `e == null` put
/// it in the alternate.
fn nullish_guard<'b, 'a>(test: &'b Expression<'a>) -> Option<(&'b str, bool)> {
    let Expression::BinaryExpression(b) = test else {
        return None;
    };
    // A strict comparison has to be against `void 0` itself: `undefined !== null`
    // is true, so `x !== null` leaves `x` undefined on the branch the memo
    // pattern promises is written. A loose one covers both nullish values.
    let (defined_in_consequent, strict) = match b.operator {
        BinaryOperator::StrictInequality => (true, true),
        BinaryOperator::Inequality => (true, false),
        BinaryOperator::StrictEquality => (false, true),
        BinaryOperator::Equality => (false, false),
        _ => return None,
    };
    let name = |e: &'b Expression<'a>| match e {
        Expression::Identifier(id) => Some(id.name.as_str()),
        _ => None,
    };
    // `void 0` and `null` only: the name `undefined` can be bound to anything,
    // and a guard that is not a guard would collapse a ternary that is not a
    // memo.
    let intrinsic = |e: &Expression| {
        let void = matches!(e, Expression::UnaryExpression(u) if u.operator == UnaryOperator::Void);
        void || (!strict && matches!(e, Expression::NullLiteral(_)))
    };
    let named = name(&b.left)
        .filter(|_| intrinsic(&b.right))
        .or_else(|| name(&b.right).filter(|_| intrinsic(&b.left)))?;
    Some((named, defined_in_consequent))
}

/// Whether a handle is pinned to a `.graphql` module on EVERY value it can take.
///
/// This is what tells "resolvable and not ours" from "we could not tell". A
/// ternary is one branch per call, so a handle whose other branch is a bare
/// parameter is only half read: the branch that names another operation says
/// nothing about the branch that might name this one, and answering `true` here
/// would drop the site instead of withdrawing what it might contradict.
fn every_branch_names_a_module(value: &Value, scopes: &Scopes, depth: usize) -> bool {
    if depth >= MAX_DEPTH {
        return false;
    }
    let next = depth + 1;
    match value {
        // The require itself, not any call that happens to be handed one:
        // `select(h, n("Other.graphql"))` may return `h`, and `h` may be this
        // operation.
        Value::Call(name) => name.as_deref().is_some_and(|n| n.ends_with(".graphql")),
        // Both branches, because one call takes one of them: a ternary between
        // another operation's module and something this pass cannot read is not
        // a handle it has read.
        Value::Either(a, b) => {
            every_branch_names_a_module(a, scopes, next)
                && every_branch_names_a_module(b, scopes, next)
        }
        // `a && b` hands the call `b`, or a falsy `a` that is no handle at all.
        Value::AndThen(_, rhs) => every_branch_names_a_module(rhs, scopes, next),
        // `a || b` and `a ?? b` DO hand the call `a` when it is there, so the
        // fallback naming a module says nothing about what `a` is.
        Value::OrElse(lhs, rhs) | Value::Coalesce(lhs, rhs) => {
            every_branch_names_a_module(lhs, scopes, next)
                && every_branch_names_a_module(rhs, scopes, next)
        }
        Value::Ref(name) => match scopes.lookup(name) {
            Some(bound) => every_branch_names_a_module(bound, scopes, next),
            None => false,
        },
        _ => false,
    }
}

/// Whether a value is (or reaches) a `require`-style call naming `module`.
///
/// The handle a Relay call is given is `n("X.graphql")`, usually behind the
/// minifier's memoising ternary, so the check looks through the expression
/// rather than at its outermost node.
fn references_module(value: &Value, module: &str, scopes: &Scopes, depth: usize) -> bool {
    if depth >= MAX_DEPTH {
        return false;
    }
    let next = depth + 1;
    match value {
        // The require itself. A call merely HANDED the module may return
        // something else: `select(h, n("X.graphql"))` is not `n("X.graphql")`.
        Value::Call(name) => name.as_deref() == Some(module),
        // Every branch, because one call takes one of them. `h || n("X.graphql")`
        // hands the call `h` whenever `h` is there, so reading it as this
        // operation's would merge whatever `h` sends into this operation's
        // evidence - and with one site, an unsupported `always`.
        Value::Either(a, b) => {
            references_module(a, module, scopes, next) && references_module(b, module, scopes, next)
        }
        Value::OrElse(lhs, rhs) | Value::Coalesce(lhs, rhs) => {
            references_module(lhs, module, scopes, next)
                && references_module(rhs, module, scopes, next)
        }
        // `a && b` hands the call `b`, or a falsy `a` that is no handle at all.
        Value::AndThen(_, rhs) => references_module(rhs, module, scopes, next),
        Value::Ref(name) => match scopes.lookup(name) {
            Some(bound) => references_module(bound, module, scopes, next),
            None => false,
        },
        _ => false,
    }
}

/// Whether ANY value the handle can take names `module`. The mirror of
/// [`references_module`], which asks whether every one of them does: between the
/// two sits a handle that is sometimes this operation and sometimes not, which
/// is a call this pass cannot read as either.
fn may_reference_module(value: &Value, module: &str, scopes: &Scopes, depth: usize) -> bool {
    if depth >= MAX_DEPTH {
        return false;
    }
    let next = depth + 1;
    match value {
        Value::Call(name) => name.as_deref() == Some(module),
        Value::Either(a, b) | Value::OrElse(a, b) | Value::Coalesce(a, b) => {
            may_reference_module(a, module, scopes, next)
                || may_reference_module(b, module, scopes, next)
        }
        Value::AndThen(_, rhs) => may_reference_module(rhs, module, scopes, next),
        Value::Ref(name) => match scopes.lookup(name) {
            Some(bound) => may_reference_module(bound, module, scopes, next),
            None => false,
        },
        _ => false,
    }
}

// ─── the caller-module scan ───// ─── the caller-module scan ──────────────────────────────────────────────────

/// Collects the variables object of every Relay call in a caller module that
/// sends this operation.
struct CallSiteCollector<'d> {
    transports: &'d crate::transport::Transports,
    loader_calls: std::collections::HashSet<u32>,
    /// The `<name>.graphql` module whose call sites we want.
    module: String,
    /// Whether the caller depends on exactly one `.graphql` module, in which case
    /// a call whose handle argument cannot be tied to a module can only be this
    /// one.
    sole_operation: bool,
    scopes: Scopes,
    sites: Vec<SiteTree>,
    /// Calls that send this operation whose variables object could not be read.
    unreadable_sites: usize,
    /// Whether a recovered site carries a spread whose keys could not be listed,
    /// so a declared key nothing wrote may still be reaching the wire.
    /// Paths whose keys a spread or a computed key may still be writing, from
    /// any recovered site. The empty path is the variables object itself.
    opaque_paths: Vec<Opaque>,
    /// Whether the function about to be walked is the callee of a call: an
    /// IIFE runs its body where it is written, so what it writes is not
    /// something the code after it may or may not see.
    invoked: bool,
    /// Whether the body about to be walked is an invoked async one, which runs
    /// only as far as its first `await` before the call returns.
    suspends: bool,
    /// Whether an `await` reached from here suspends the body being walked, so
    /// what follows it is a branch the call does not run.
    suspend_on_await: bool,
    /// How many such branches are open in the statement being walked.
    suspended: usize,
    /// The label the loop being walked was written under, for the `continue`
    /// that names one: `continue outer` from an inner loop leaves that inner
    /// loop, and from the labelled loop itself it does not.
    label: Option<String>,
    /// The values a direct call passes, for the parameters of the body it runs.
    /// `None` in the slot for an argument written `void 0`: a parameter with a
    /// default takes the default for that one, exactly as it does for an
    /// argument that is not there at all.
    call_arguments: Option<Vec<Option<Value>>>,
    /// Whether this pass is a second reading of a body already walked - a loop
    /// on its way round again. Its call sites are real and are kept; what it
    /// could not read was already counted the first time.
    replaying: bool,
    /// Where each matched call's variables argument starts in this caller. The
    /// shape pass reads the same text and needs the same calls: one that belongs
    /// to another operation of the same module is not this operation's shape
    /// either.
    variable_arguments: Vec<u32>,
    /// How many branching statements enclose the node being visited. A write
    /// inside one may not run before the call; a write at zero does.
    diag: &'d mut PresenceDiagnostics,
    /// The kind of the variable declaration being walked. Declarators no
    /// longer carry it themselves, so the declaration visitor records it
    /// where a destructured declarator needs to know whether it was `var`.
    decl_kind: Option<oxc_ast::ast::VariableDeclarationKind>,
}

impl<'a> Visit<'a> for CallSiteCollector<'_> {
    fn visit_program(&mut self, program: &oxc_ast::ast::Program<'a>) {
        self.scopes.push(HashMap::new());
        walk::walk_program(self, program);
        self.scopes.pop();
    }

    fn visit_function(
        &mut self,
        func: &oxc_ast::ast::Function<'a>,
        flags: oxc_syntax::scope::ScopeFlags,
    ) {
        self.scopes
            .push(func.body.as_deref().map(hoisted_vars).unwrap_or_default());
        // `var f = function x(){…x…}` sees its own name throughout its body, and
        // that name is the function - a key holding one is dropped by
        // `JSON.stringify`, so an outer `x` must not answer for it.
        if let Some(id) = &func.id {
            // The name IS the function throughout the body: truthy, non-nullish,
            // and a value `JSON.stringify` drops - which is what `Dropped` says,
            // and what makes `x || !0` the function rather than the fallback.
            self.scopes.bind(id.name.as_str(), Value::Dropped);
        }
        let invoked = std::mem::take(&mut self.invoked);
        // Every ordinary function has its own `arguments`, an object that is
        // there on every call however few were passed. Bound before the
        // parameters, so a parameter of that name shadows it as JS does. An
        // arrow has no `arguments` of its own and reads the enclosing one,
        // which is why this is not in the arrow's visitor.
        self.scopes.bind("arguments", Value::Defined);
        self.bind_params(&func.params);
        // A function body is a branch of its own: whether it ever runs is not
        // this pass's to say, so what it writes to an enclosing binding reaches
        // the code inside it and joins with the old value for everything else.
        // `function init(){x = !0}` beside `function send(){…x…}` is the case -
        // `send` may be called without `init` ever having been. And it is walked
        // twice for the same reason a loop body is: a function called again
        // reads what its own last call left behind.
        // The flag is set here, next to the walk that reads it, so a default
        // in the parameters cannot spend it on a body of its own.
        self.suspends = invoked && func.r#async;
        // An `await` inside this body is this body's suspension and not the one
        // being split above it.
        let outer = std::mem::take(&mut self.suspend_on_await);
        match invoked {
            true => walk::walk_function(self, func, flags),
            false => self.read_until_it_settles(|v| walk::walk_function(v, func, flags)),
        }
        self.suspends = false;
        self.suspend_on_await = outer;
        self.scopes.pop();
    }

    fn visit_arrow_function_expression(
        &mut self,
        func: &oxc_ast::ast::ArrowFunctionExpression<'a>,
    ) {
        let invoked = std::mem::take(&mut self.invoked);
        self.scopes.push(match &func.body {
            oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) => hoisted_vars(body),
            _ => HashMap::new(),
        });
        self.bind_params(&func.params);
        self.suspends = invoked && func.r#async;
        let outer = std::mem::take(&mut self.suspend_on_await);
        match (invoked, func.get_function_body(), func.get_expression()) {
            (true, None, Some(expression)) if self.suspends => {
                // An expression body never reaches `visit_statements`, where
                // the suspension split lives. Walk it under that split: writes
                // before the first `await` stand, writes after it join as a
                // branch, exactly as a statement list would.
                walk::walk_formal_parameters(self, &func.params);
                self.suspend_on_await = true;
                self.visit_expression(expression);
                self.suspend_on_await = false;
                let opened = std::mem::take(&mut self.suspended);
                for _ in 0..opened {
                    let exits = self.scopes.take_branch();
                    self.scopes.join_all_arms(vec![exits], false);
                }
            }
            (true, _, _) => walk::walk_arrow_function_expression(self, func),
            (false, _, _) => {
                self.read_until_it_settles(|v| walk::walk_arrow_function_expression(v, func))
            }
        }
        self.suspends = false;
        self.suspend_on_await = outer;
        self.scopes.pop();
    }

    /// A default runs only when the argument is missing, so what it writes is
    /// not something the body can count on: `function f(t = (z = !0))` leaves
    /// `z` undefined on every call that passes `t`.
    fn visit_formal_parameter(&mut self, param: &oxc_ast::ast::FormalParameter<'a>) {
        self.visit_binding_pattern(&param.pattern);
        if let Some(initializer) = &param.initializer {
            self.in_branch(|v| v.visit_expression(initializer));
        }
    }

    /// `let {x = (z = !0)} = opts` runs the default only when the property is
    /// missing, exactly like a parameter's.
    fn visit_assignment_pattern(&mut self, pattern: &oxc_ast::ast::AssignmentPattern<'a>) {
        self.visit_binding_pattern(&pattern.left);
        self.in_branch(|v| v.visit_expression(&pattern.right));
    }

    fn visit_catch_clause(&mut self, clause: &oxc_ast::ast::CatchClause<'a>) {
        // `catch (x)` binds `x` for the handler only, and the thrown value is
        // whatever was thrown - nothing this pass can judge. Without the frame
        // the name falls through to an enclosing binding of the same spelling.
        self.scopes.push_block();
        if let Some(param) = &clause.param {
            for ident in param.pattern.get_binding_identifiers() {
                self.scopes.bind(ident.name.as_str(), Value::MaybeUndefined);
            }
        }
        walk::walk_catch_clause(self, clause);
        self.scopes.pop();
    }

    /// A statement list stops where the code does: nothing after a `return`,
    /// `throw`, `break` or `continue` runs, so a call written there is not one
    /// the client makes and its variables object is not evidence.
    ///
    /// An invoked async body stops twice over: the call runs it as far as the
    /// first `await` and returns there, so the statements up to that point are
    /// as certain as any straight line, and everything from it on is a branch
    /// the code after the call may or may not have seen.
    fn visit_statements(
        &mut self,
        statements: &oxc_allocator::Vec<'a, oxc_ast::ast::Statement<'a>>,
    ) {
        // The flag belongs to this list alone: a nested body inside the prefix
        // suspends at its own `await`, not at this one's.
        let suspends = std::mem::take(&mut self.suspends);
        for (index, statement) in statements.iter().enumerate() {
            if suspends && suspends_here(statement) {
                // The suspension can sit anywhere inside the statement that
                // carries it - `x = !0, await q()`, `q(x = !0, await p())` - and
                // everything evaluated before it has run by the time the call
                // returns. So the statement is walked with the `await` itself
                // opening a branch: what comes after it joins, what came before
                // stands.
                self.suspend_on_await = true;
                self.visit_statement(statement);
                self.suspend_on_await = false;
                let opened = std::mem::take(&mut self.suspended);
                for _ in 0..opened {
                    let exits = self.scopes.take_branch();
                    self.scopes.join_all_arms(vec![exits], false);
                }
                let rest = &statements[index + 1..];
                self.read_until_it_settles(|v| {
                    for statement in rest {
                        v.visit_statement(statement);
                        if always_leaves(statement) {
                            break;
                        }
                    }
                });
                return;
            }
            self.visit_statement(statement);
            if always_leaves(statement) {
                break;
            }
        }
    }

    fn visit_block_statement(&mut self, block: &oxc_ast::ast::BlockStatement<'a>) {
        // `let` and `const` cover the whole block, not the part after the line
        // that declares them: a closure written above one captures THAT binding,
        // so the names go in before the statements are walked.
        self.scopes.push_frame(lexical_names(&block.body), false);
        walk::walk_block_statement(self, block);
        self.scopes.pop();
    }

    /// Each arm is its own branch: what the `if` writes is not what the `else`
    /// reads, and neither is what follows the statement.
    fn visit_if_statement(&mut self, stmt: &oxc_ast::ast::IfStatement<'a>) {
        self.visit_expression(&stmt.test);
        // A test that is a literal decides the statement: `if (!1) fetchQuery(…)`
        // is a call the client never makes, and its variables object is not
        // evidence about anything. The arm that runs is not a branch either -
        // the code after the statement is on it and on no other path.
        if let Some(taken) = static_truth(&stmt.test) {
            match (taken, &stmt.alternate) {
                (true, _) => self.visit_statement(&stmt.consequent),
                (false, Some(alternate)) => self.visit_statement(alternate),
                (false, None) => {}
            }
            return;
        }
        // An arm that returns is a path the code after the statement is not on,
        // so what it wrote is not a value that code can read: `if (t) { x = void
        // 0; return } fetchQuery(op, {a: x})` sends `a` on every call that
        // reaches it.
        let returns = never_falls_through(&stmt.consequent);
        let Some(alternate) = &stmt.alternate else {
            if returns {
                self.scopes.enter_branch();
                self.visit_statement(&stmt.consequent);
                self.scopes.take_branch();
            } else {
                self.in_branch(|v| v.visit_statement(&stmt.consequent));
            }
            return;
        };
        // Both arms start from the state before the statement, and the code
        // after it sees their two exits: `var x; if (t) x = !0; else x = !1;`
        // leaves no path on which `x` is still `undefined`.
        self.scopes.enter_branch();
        self.visit_statement(&stmt.consequent);
        let first = self.scopes.take_branch();
        self.scopes.enter_branch();
        self.visit_statement(alternate);
        let second = self.scopes.take_branch();
        // With one arm returning, the code after the statement is on the other
        // arm and on no other path, so that arm answers for it alone.
        match (returns, never_falls_through(alternate)) {
            (true, true) => {}
            (true, false) => self.scopes.join_all_arms(vec![second], true),
            (false, true) => self.scopes.join_all_arms(vec![first], true),
            (false, false) => self.scopes.join_arms(first, second),
        }
    }

    fn visit_labeled_statement(&mut self, stmt: &oxc_ast::ast::LabeledStatement<'a>) {
        let outer = self.label.replace(stmt.label.name.as_str().to_string());
        self.visit_statement(&stmt.body);
        self.label = outer;
    }

    fn visit_for_statement(&mut self, stmt: &oxc_ast::ast::ForStatement<'a>) {
        // `for (let x …)` binds `x` for the loop and nothing after it, so the
        // header needs a block of its own around header and body alike. And the
        // update runs AFTER the body, which the generic walker has the other way
        // round: the first pass through the body has not seen it.
        self.scopes.push_block();
        if let Some(init) = &stmt.init {
            match init {
                oxc_ast::ast::ForStatementInit::VariableDeclaration(decl) => {
                    self.visit_variable_declaration(decl);
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        self.visit_expression(expr);
                    }
                }
            }
        }
        if let Some(test) = &stmt.test {
            self.visit_expression(test);
            // `for (; !1;) …` runs its body no times at all, and the update with
            // it: a call written there is not one the client makes.
            if static_truth(test) == Some(false) {
                self.scopes.pop();
                return;
            }
        }
        // The label belongs to this loop and not to one written inside it.
        let own_label = self.label.take();
        // Round again: every iteration after the first reads what the body and
        // the update left behind. `for (; t; x = void 0) { fetchQuery(op, {a:
        // x}) }` sends `a` once and omits it thereafter.
        self.read_until_it_settles(|v| {
            v.visit_statement(&stmt.body);
            // A body that leaves the loop leaves it before the update: `for (;;
            // x = !0) { x = void 0; break }` ends on the `undefined`. A
            // `continue` is the opposite - it goes to the update - so the two
            // cannot be asked with one question.
            if let Some(update) = &stmt.update
                && !leaves_the_loop(&stmt.body, own_label.as_deref())
            {
                v.visit_expression(update);
            }
        });
        self.scopes.pop();
    }

    fn visit_for_in_statement(&mut self, stmt: &oxc_ast::ast::ForInStatement<'a>) {
        // Same shape as `for of`, with one difference: what a `for in` writes is
        // a property NAME, which is a string on every iteration - never
        // `undefined`, however little this pass knows about the object.
        self.scopes.push_block();
        self.visit_expression(&stmt.right);
        self.read_until_it_settles(|v| {
            match stmt.left.as_assignment_target() {
                Some(target) => {
                    let mut names = Vec::new();
                    collect_assignment_target_names(target, &mut names);
                    let key = match target {
                        oxc_ast::ast::AssignmentTarget::AssignmentTargetIdentifier(_) => {
                            Value::Defined
                        }
                        _ => Value::MaybeUndefined,
                    };
                    for name in names {
                        v.scopes.bind_assignment(&name, key.clone());
                    }
                }
                None => {
                    if let oxc_ast::ast::ForStatementLeft::VariableDeclaration(decl) = &stmt.left {
                        v.visit_variable_declaration(decl);
                        // The declaration has no initializer, and the ordinary
                        // reading of that is `undefined` - but this header
                        // writes the name on every iteration, with a property
                        // NAME, which is a string.
                        for declarator in &decl.declarations {
                            if let Some(name) = declarator.id.get_identifier_name() {
                                v.scopes.bind_assignment(name.as_str(), Value::Defined);
                            }
                        }
                    }
                }
            }
            v.visit_statement(&stmt.body);
        });
        self.scopes.pop();
    }

    fn visit_for_of_statement(&mut self, stmt: &oxc_ast::ast::ForOfStatement<'a>) {
        // `for (let x …)` binds `x` for the loop and nothing after it, so the
        // header needs a block of its own around header and body alike. The
        // thing iterated is evaluated ONCE, before any of it - only the binding
        // and the body go round - and a header that writes an EXISTING binding
        // rewrites it per element, with whatever the list holds.
        self.scopes.push_block();
        // What the list holds, when it is written where it is iterated: every
        // element folded, since the binding is each of them in turn. A hole or a
        // spread is an element this pass cannot name, and then it has none.
        //
        // Each one taken as it is evaluated, in order, because an element can
        // write a binding an earlier one read: `[y, (y = !0, 1)]` holds the `y`
        // from before that write. And because the loop body cannot reach back
        // into an element the list has already produced. An object keeps its
        // reference, so a write through the binding still reaches it.
        let element = match &stmt.right {
            Expression::ArrayExpression(array) => {
                let mut values = Some(Vec::with_capacity(array.elements.len()));
                for element in &array.elements {
                    let Some(expression) = element.as_expression() else {
                        // A spread is an element this pass cannot count, but its
                        // operand is still evaluated where it is written and can
                        // write a binding the body reads. A hole evaluates
                        // nothing.
                        if let oxc_ast::ast::ArrayExpressionElement::SpreadElement(spread) = element
                        {
                            self.visit_expression(&spread.argument);
                        }
                        values = None;
                        continue;
                    };
                    self.visit_expression(expression);
                    let value = convert(expression, 0);
                    let value = match self.scopes.resolve(&value, 0) {
                        Value::Object(_) | Value::Array(_) => value,
                        _ => settle(&value, &self.scopes, 0),
                    };
                    if let Some(values) = values.as_mut() {
                        values.push(value);
                    }
                }
                values.and_then(|values| values.into_iter().reduce(either))
            }
            other => {
                self.visit_expression(other);
                None
            }
        };
        // `for (const x of [])` runs its body no times at all, the same as a
        // `while (!1)`, so a call written there is not one the client makes.
        if empty_list(&stmt.right) {
            self.scopes.pop();
            return;
        }
        self.read_until_it_settles(|v| {
            match stmt.left.as_assignment_target() {
                Some(target) => {
                    let mut names = Vec::new();
                    collect_assignment_target_names(target, &mut names);
                    for name in names {
                        v.scopes.bind_assignment(&name, Value::MaybeUndefined);
                    }
                }
                None => {
                    if let oxc_ast::ast::ForStatementLeft::VariableDeclaration(decl) = &stmt.left {
                        v.visit_variable_declaration(decl);
                        // `for (const x of [!0])` writes `x` with one of the
                        // list's own elements, and the list is right here. Every
                        // element, because the body runs once for each of them.
                        if let Some(element) = element.clone()
                            && let Some(name) = decl
                                .declarations
                                .first()
                                .and_then(|d| d.id.get_identifier_name())
                        {
                            v.scopes.bind(name.as_str(), element);
                        }
                    }
                }
            }
            v.visit_statement(&stmt.body);
        });
        self.scopes.pop();
    }

    fn visit_while_statement(&mut self, stmt: &oxc_ast::ast::WhileStatement<'a>) {
        // `while (!1) …` runs its body no times at all, so a call written there
        // is not one the client makes.
        if static_truth(&stmt.test) == Some(false) {
            self.visit_expression(&stmt.test);
            return;
        }
        self.read_until_it_settles(|v| walk::walk_while_statement(v, stmt));
    }

    fn visit_do_while_statement(&mut self, stmt: &oxc_ast::ast::DoWhileStatement<'a>) {
        // The body runs before the test is ever evaluated, so the first
        // iteration is on every path through the statement - unlike a `while`,
        // whose body a falsy test skips entirely.
        self.visit_statement(&stmt.body);
        self.visit_expression(&stmt.test);
        // `do {…} while (!1)` has run its body exactly once by now, and there is
        // no second iteration to read. Replaying it would record a call the
        // client never makes with the state the first pass left behind.
        if static_truth(&stmt.test) == Some(false) {
            return;
        }
        self.read_until_it_settles(|v| walk::walk_do_while_statement(v, stmt));
    }

    /// Each case from the state before the statement: a `break` makes them
    /// exclusive, so what one writes is not what the next reads. Only a
    /// `default` makes the set exhaustive - without one, no case may run at all.
    fn visit_switch_statement(&mut self, stmt: &oxc_ast::ast::SwitchStatement<'a>) {
        self.visit_expression(&stmt.discriminant);
        // The cases share one block: a `let` in a case belongs to the switch and
        // is gone after it, so without a frame of its own it wrote into the
        // enclosing function and outlived the statement.
        self.scopes.push_block();
        for case in &stmt.cases {
            for (name, value) in lexical_names(&case.consequent) {
                self.scopes.bind(&name, value);
            }
        }
        let mut arms = Vec::with_capacity(stmt.cases.len());
        let mut has_default = false;
        // A case the one above it falls into is entered from two places: the
        // discriminant matching it, and the case above running first. Whether a
        // `break` ends that case is not read here, and carrying its exit is the
        // half that cannot claim a key the client may omit.
        let mut falls_through: Vec<ArmExit> = Vec::new();
        // Whether the case above this one can run into it, which is not the
        // same as whether it left anything behind: a case that writes nothing
        // and does not break still hands control down.
        let mut entered_from_above = false;
        for (index, case) in stmt.cases.iter().enumerate() {
            has_default |= case.test.is_none();
            // A case's test is evaluated before its body and after the tests of
            // the cases above it, and only up to the one that matches: walking
            // it here rather than in a prepass keeps a later test out of an
            // earlier body. Which case matches is not read, so each test's own
            // writes join with the state around them.
            if let Some(test) = &case.test {
                self.in_branch(|v| v.visit_expression(test));
            }
            self.scopes.enter_branch();
            self.scopes.carry(&falls_through);
            // `default` is where the switch goes when NO test matched, so every
            // test below it has already run by the time its body does: `switch
            // (t) { default: …x…; break; case (x = void 0, 1): break }` reaches
            // the default with `x` cleared. A case's own body is the other way
            // round - it runs the moment its test matches, before any test
            // below it.
            if case.test.is_none() {
                // On the no-match path they have all run. A case above that can
                // fall into this one is the other way in, and on THAT path none
                // of them has, so their writes join rather than stand. Where
                // nothing can fall in - no case above, or every one of them
                // leaves - the no-match path is the only way here and the tests
                // are as certain as any line above the switch.
                let reached = |v: &mut Self| {
                    for below in stmt.cases.iter().skip(index + 1) {
                        if let Some(test) = &below.test {
                            v.visit_expression(test);
                        }
                    }
                };
                match entered_from_above {
                    true => self.in_branch(reached),
                    false => reached(self),
                }
            }
            self.visit_statements(&case.consequent);
            let exits = self.scopes.take_branch();
            // Whether the case LEFT, not what its last line is: the walk stops
            // at the first abrupt statement, and anything written after one is
            // text rather than code.
            let leaves = case.consequent.iter().any(always_leaves);
            entered_from_above = !leaves;
            falls_through = match leaves {
                true => Vec::new(),
                false => exits.clone(),
            };
            arms.push(exits);
        }
        self.scopes.join_all_arms(arms, has_default);
        self.scopes.pop();
    }

    /// The handler runs from wherever the block threw, which is any point in
    /// it, so it reads the state the `try` started from or any the block had
    /// reached by then - never only the one the block would have finished with.
    fn visit_try_statement(&mut self, stmt: &oxc_ast::ast::TryStatement<'a>) {
        self.scopes.enter_branch();
        self.scopes.watch();
        self.visit_block_statement(&stmt.block);
        let mut passed_through = self.scopes.watched();
        let block = self.scopes.take_branch();
        let mut arms = vec![block];
        if let Some(handler) = &stmt.handler {
            self.scopes.enter_branch();
            self.scopes.watch();
            // The throw comes from a point in the block this pass does not know,
            // so the handler reads the state the block started from or ANY state
            // the block wrote on the way: `x = void 0; mayThrow(); x = !0` can
            // throw between the two writes, and the value in between is one the
            // handler sees.
            self.scopes.carry_values(&passed_through);
            self.visit_catch_clause(handler);
            // A handler can throw as well, and then the finalizer runs from
            // wherever IT had reached.
            passed_through.extend(self.scopes.watched());
            arms.push(self.scopes.take_branch());
        }
        // With a handler, the code after the statement is reached on either arm.
        // With none, it is reached only by completing the block, so what the
        // block wrote is what it reads - there is no path around it.
        let exhaustive = stmt.handler.is_none();
        self.scopes.join_all_arms(arms, exhaustive);
        if let Some(finalizer) = &stmt.finalizer {
            // A `finally` runs on the way out however the block left: normally,
            // or on a throw from any point in it. So it is walked from the
            // states the block passed through as well as the one it ended on -
            // and then those are taken back, because the code AFTER the
            // statement is only reached by leaving the block normally.
            //
            // What the finalizer itself wrote stands either way: it always runs.
            self.scopes.enter_branch();
            self.scopes.carry_values(&passed_through);
            self.scopes.watch();
            self.visit_block_statement(finalizer);
            // What it LEAVES each name at, read at the end of the walk: a write
            // inside an `if` in there has already joined with the path around
            // it, and replaying the raw write would put back the unconditional
            // value that join was there to weaken.
            let wrote = self.scopes.watched();
            let left: Vec<(usize, String, Value)> = wrote
                .iter()
                .filter_map(|(frame, name, _)| {
                    let value = self.scopes.frames.get(*frame)?.get(name)?.clone();
                    Some((*frame, name.clone(), value))
                })
                .collect();
            self.scopes.take_branch();
            for (frame, name, value) in left {
                self.scopes.write_frame(frame, &name, value);
            }
        }
    }

    /// A write inside a short-circuit or a ternary arm runs only when that arm
    /// does, exactly like one inside an `if`.
    fn visit_logical_expression(&mut self, expr: &oxc_ast::ast::LogicalExpression<'a>) {
        self.visit_expression(&expr.left);
        // A literal left side decides the operator: `!1 && fetchQuery(…)` runs
        // nothing on the right, and `!1 || fetchQuery(…)` runs it on every path
        // rather than on a branch. `??` asks about nullish rather than truth,
        // and a literal that is neither `null` nor `undefined` settles it the
        // same way.
        let decided = match expr.operator {
            LogicalOperator::And => static_truth(&expr.left),
            LogicalOperator::Or => static_truth(&expr.left).map(|truth| !truth),
            LogicalOperator::Coalesce => match self.nullish(&expr.left) {
                true => Some(true),
                false => static_truth(&expr.left).map(|_| false),
            },
        };
        match decided {
            Some(true) => self.visit_expression(&expr.right),
            Some(false) => {}
            None => self.in_branch(|v| v.visit_expression(&expr.right)),
        }
    }

    /// Both arms from the state before the ternary, the same as an `if`: only
    /// one of them runs, so a call in the second must not read what the first
    /// wrote.
    /// The point an async body stops: what the `await` is applied to has been
    /// evaluated, and nothing after it runs before the call returns.
    fn visit_await_expression(&mut self, expr: &oxc_ast::ast::AwaitExpression<'a>) {
        self.visit_expression(&expr.argument);
        if self.suspend_on_await {
            self.scopes.enter_branch();
            self.suspended += 1;
        }
    }

    fn visit_computed_member_expression(
        &mut self,
        member: &oxc_ast::ast::ComputedMemberExpression<'a>,
    ) {
        self.visit_expression(&member.object);
        // `t?.[x = !0]` reads the base first and stops there when it is nullish,
        // so the subscript is a branch: a write inside one is not a write the
        // path around the chain makes.
        if member.optional || optional_link(&member.object) {
            self.in_branch(|v| v.visit_expression(&member.expression));
        } else {
            self.visit_expression(&member.expression);
        }
    }

    fn visit_conditional_expression(&mut self, expr: &oxc_ast::ast::ConditionalExpression<'a>) {
        self.visit_expression(&expr.test);
        // A literal test takes one arm on every path, so what that arm writes is
        // not something the code after it may have missed.
        if let Some(taken) = static_truth(&expr.test) {
            match taken {
                true => self.visit_expression(&expr.consequent),
                false => self.visit_expression(&expr.alternate),
            }
            return;
        }
        self.scopes.enter_branch();
        self.visit_expression(&expr.consequent);
        let first = self.scopes.take_branch();
        self.scopes.enter_branch();
        self.visit_expression(&expr.alternate);
        let second = self.scopes.take_branch();
        self.scopes.join_arms(first, second);
    }

    fn visit_variable_declaration(&mut self, decl: &oxc_ast::ast::VariableDeclaration<'a>) {
        let outer = self.decl_kind.replace(decl.kind);
        walk::walk_variable_declaration(self, decl);
        self.decl_kind = outer;
    }

    fn visit_variable_declarator(&mut self, d: &VariableDeclarator<'a>) {
        // A destructured declaration binds names the same way, and an unbound one
        // falls through to an enclosing scope: `let {x} = opts` beside an outer
        // `x` would otherwise resolve to the outer value. What it extracts is not
        // modelled, so those names are passthroughs.
        let function_scoped = self.decl_kind.is_some_and(|kind| kind.is_var());
        if d.id.get_identifier_name().is_none() {
            for ident in d.id.get_binding_identifiers() {
                // Where a plain `var` lands: a block does not hold it, so a
                // write through the name after the block still reaches what the
                // destructuring bound.
                match function_scoped {
                    true => self
                        .scopes
                        .bind_function_scoped(ident.name.as_str(), Value::MaybeUndefined),
                    false => self.scopes.bind(ident.name.as_str(), Value::MaybeUndefined),
                }
            }
        }
        // The initializer runs before the name holds anything: a call inside it
        // sees the binding as it was, which for a `var` is the hoisted
        // `undefined`. Walking it after the bind let `var x = (fetchQuery(op,
        // {a: x}), !0)` read the value the statement was about to install.
        walk::walk_variable_declarator(self, d);
        if let Some(name) = d.id.get_identifier_name() {
            // An uninitialized declaration is still a binding: it shadows an
            // outer name of the same spelling, and until something writes it the
            // value is `undefined`. Skipping it let `var x;` inside a module that
            // also binds `x` resolve to the module's value.
            //
            // Settled, not left as a reference: `var y = x; x = !0` copies what
            // `x` held, and following the name afterwards would hand `y` a value
            // it never had. An object keeps its reference, because a write
            // through either name reaches the one object.
            // `var x;` after `var x = !0` is not a write: JS redeclares the
            // name and leaves the value alone. Only when the frame this
            // declaration lands in binds the name already - the hoisted
            // `undefined` is not a value anything wrote.
            let frame = if function_scoped {
                self.scopes.function_frame()
            } else {
                self.scopes.frames.len().checked_sub(1)
            };
            if d.init.is_none()
                && frame.is_some_and(|frame| self.scopes.binds_here(frame, name.as_str()))
            {
                return;
            }
            let value = match d.init.as_ref() {
                Some(init) => {
                    let value = convert(init, 0);
                    match self.scopes.resolve(&value, 0) {
                        Value::Object(_) | Value::Array(_) => value,
                        _ => settle(&value, &self.scopes, 0),
                    }
                }
                None => Value::MaybeUndefined,
            };
            if function_scoped {
                self.scopes.bind_function_scoped(name.as_str(), value);
            } else {
                self.scopes.bind(name.as_str(), value);
            }
            return;
        }
        // A name taken out of a source this pass can read holds what was
        // written there, references included: the conservative value bound
        // above hides a later write through the new name from the object it
        // reaches. Written after the initializer for the same reason the plain
        // name is.
        if let Some(init) = d.init.as_ref() {
            let source = convert(init, 0);
            let mut bindings = Vec::new();
            destructured_values(&d.id, Some(source), &self.scopes, 0, &mut bindings);
            for (name, value) in bindings {
                match function_scoped {
                    true => self.scopes.bind_function_scoped(&name, value),
                    false => self.scopes.bind(&name, value),
                }
            }
        }
        // A rest binding is a container the destructuring builds: `{...x}`
        // leaves an object and `[...x]` an array, on every path that gets past
        // the statement. Written after the initializer, because until it has
        // run the name holds the `undefined` it was hoisted with - a call
        // inside the initializer reads THAT.
        for name in rest_names(&d.id) {
            self.scopes.bind_assignment(&name, Value::Defined);
        }
    }

    fn visit_assignment_expression(&mut self, n: &AssignmentExpression<'a>) {
        // The right side runs first: `x = fetchQuery(op, {a: x})` sends the `x`
        // from before the assignment, so the call inside it has to be read
        // against that binding rather than against the one this write installs.
        //
        // `x ||= v` is the exception: the right side runs only when the left is
        // falsy, so a write inside it is one the path around it does not make.
        if n.operator.is_logical() {
            self.visit_assignment_target(&n.left);
            self.in_branch(|v| v.visit_expression(&n.right));
        } else {
            walk::walk_assignment_expression(self, n);
        }
        // The memoised require is written `e !== void 0 ? e : e = n("X.graphql")`,
        // so the binding for the operation handle exists only as an assignment.
        if let Some(name) = wa_oxc::assignment_target_name(&n.left) {
            // What the name holds before this write, for the logical operators
            // that can yield it.
            let before = Value::Ref(name.to_string());
            // The name now says something else, so any alias holding it keeps
            // what it was given rather than following the name here.
            self.scopes.detach_aliases(name);
            // Not the right side: `x &&= v` leaves `x` alone when it is falsy,
            // so the binding afterwards is what the whole expression yields.
            // Which of the two it is turns on the value the name already held,
            // and reading that as unknown published `x = !0; x ||= void 0` as a
            // key the client sometimes omits.
            let value = match n.operator.is_logical() {
                true => logical_value(n, carried(settle(&before, &self.scopes, 0)), 0),
                false => assignment_value(n, 0),
            };
            self.scopes.bind_assignment(name, value);
        } else if let Some(idents) = destructured_assignment_names(&n.left) {
            // `({x} = opts)` writes `x` with something this pass does not model,
            // and leaving it bound to what it held before publishes that older
            // value for a name the statement has replaced.
            for name in idents {
                self.scopes.detach_aliases(&name);
                self.scopes.bind_assignment(&name, Value::MaybeUndefined);
            }
        } else if let Some(base) = member_assignment_base(&n.left) {
            // `v.a = …` writes a key of an object this pass recovered, which the
            // literal alone does not show: WA builds a variables object and then
            // adds a key to it under a gate. Reading only the literal would
            // publish the keys it wrote and miss this one, so the write lands on
            // the recovered object - and where it cannot (a computed key, a
            // deeper path, a binding that is not an object), the object stops
            // being evidence rather than answering for a shape it no longer has.
            // `var w = v; w.a = …` mutates the one object both names hold, so
            // the write follows the alias to the binding that owns it.
            let owner = self.scopes.alias_target(base, 0);
            let updated = static_path(&n.left).and_then(|path| {
                let current = self.scopes.lookup(&owner)?.clone();
                // An accessor is not replaced by a write to it: `v.a = !0` on a
                // `set a(x){…}` runs the setter, and reading the key back still
                // goes through the getter, or through nothing at all when there
                // is none. Only a data property takes the value written.
                let written = match key_value(&current, &path, &self.scopes, 0) {
                    Some(Value::Getter) => Value::Getter,
                    Some(Value::WriteOnly) => Value::WriteOnly,
                    // Taken where it is written: `v.a = x; x = !0` stores the
                    // `undefined` `x` held at the assignment, and following the
                    // name afterwards handed the key a value it never saw. An
                    // object keeps its reference, because a write through either
                    // name reaches the one object.
                    _ => {
                        let value = assignment_value(n, 0);
                        match self.scopes.resolve(&value, 0) {
                            Value::Object(_) | Value::Array(_) => value,
                            _ => settle(&value, &self.scopes, 0),
                        }
                    }
                };
                write_key(&current, &path, written, &self.scopes, 0)
            });
            self.scopes
                .bind_assignment(&owner, updated.unwrap_or(Value::Unjudged));
        }
    }

    fn visit_update_expression(&mut self, expr: &oxc_ast::ast::UpdateExpression<'a>) {
        // `x++` leaves a number behind - `NaN` when it was not one, which
        // `JSON.stringify` writes as `null` with the key still there. Either way
        // the binding is no longer whatever it was.
        match &expr.argument {
            oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.scopes.detach_aliases(id.name.as_str());
                self.scopes
                    .bind_assignment(id.name.as_str(), Value::Defined);
            }
            // `v.a++` writes a number into the key, `NaN` included, and the key
            // is on the wire either way. Where the key cannot be named, the
            // object stops being evidence rather than keeping a value the
            // increment replaced.
            other => {
                if let Some(member) = other.as_member_expression() {
                    let mut path = Vec::new();
                    let named = member
                        .static_property_name()
                        .and_then(|key| key.as_str())
                        .and_then(|key_str| {
                            path.push(key_str.to_string());
                            base_of(member.object(), &mut path).map(|base| base.to_string())
                        });
                    match named {
                        Some(base) => {
                            let owner = self.scopes.alias_target(&base, 0);
                            path.reverse();
                            let current = self.scopes.lookup(&owner).cloned();
                            // `v.a++` reads the key and writes it back, and where
                            // the key is something this pass could not read - an
                            // accessor above all, whose getter both halves go
                            // through - what it leaves is unread too.
                            let read = current
                                .as_ref()
                                .and_then(|value| key_value(value, &path, &self.scopes, 0));
                            // An accessor stays an accessor: the increment runs
                            // its setter and reads back through its getter, or
                            // through nothing at all when it has none. A data
                            // property holding a function is not one of those -
                            // the increment leaves `NaN` in it, which is a key.
                            let written = match read {
                                Some(Value::Unjudged) => Value::Unjudged,
                                Some(Value::Getter) => Value::Getter,
                                Some(Value::WriteOnly) => Value::WriteOnly,
                                _ => Value::Defined,
                            };
                            let updated = current
                                .and_then(|current| {
                                    write_key(&current, &path, written, &self.scopes, 0)
                                })
                                .unwrap_or(Value::Unjudged);
                            self.scopes.bind_assignment(&owner, updated);
                        }
                        // A key this pass cannot name is one it cannot follow:
                        // the object stops being evidence rather than keeping
                        // the value the increment replaced.
                        None => {
                            if let Some(base) = member_base(member.object()) {
                                let owner = self.scopes.alias_target(base, 0);
                                self.scopes.bind_assignment(&owner, Value::Unjudged);
                            }
                        }
                    }
                }
            }
        }
        walk::walk_update_expression(self, expr);
    }

    fn visit_unary_expression(&mut self, expr: &oxc_ast::ast::UnaryExpression<'a>) {
        // `delete v.a` takes the key off the object both this binding and any
        // alias hold, and the expression itself is only the boolean that says it
        // worked. A key that is gone is a key `JSON.stringify` cannot write.
        if expr.operator == UnaryOperator::Delete {
            // `delete v?.a` removes the same key `delete v.a` does wherever `v`
            // is there, and a recovered object is. Neither the chain around the
            // member nor a pair of parentheses is part of the path.
            let mut target = &expr.argument;
            while let Expression::ParenthesizedExpression(inner) = target {
                target = &inner.expression;
            }
            match member_path(target).or_else(|| optional_member_path(target)) {
                Some((base, path)) => {
                    let owner = self.scopes.alias_target(base, 0);
                    let updated = self
                        .scopes
                        .lookup(&owner)
                        .cloned()
                        .and_then(|current| {
                            write_key(&current, &path, Value::MaybeUndefined, &self.scopes, 0)
                        })
                        .unwrap_or(Value::Unjudged);
                    self.scopes.bind_assignment(&owner, updated);
                }
                // `delete v[k]` takes off a key this pass cannot name, which
                // may be any of the ones it recovered.
                None => {
                    if let Some(base) = member_base(target).or_else(|| optional_member_base(target))
                    {
                        let owner = self.scopes.alias_target(base, 0);
                        self.scopes.bind_assignment(&owner, Value::Unjudged);
                    }
                }
            }
        }
        walk::walk_unary_expression(self, expr);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        // `t?.(x = !0)` and `t?.m(x = !0)` evaluate nothing when `t` is nullish,
        // so everything the call does - its arguments' writes, and the call
        // itself - belongs to a branch.
        if call.optional || optional_link(&call.callee) {
            // The callee is evaluated either way - the check is on what it
            // yields - so only the arguments and the call itself are the branch.
            if !invoked_directly(&call.callee) {
                self.visit_expression(&call.callee);
            }
            self.in_branch(|v| v.read_call(call, true));
        } else {
            self.read_call(call, false);
        }
    }
}

impl CallSiteCollector<'_> {
    /// The body of [`Visit::visit_call_expression`], split out so an optional
    /// call can run all of it inside a branch.
    fn read_call<'a>(&mut self, call: &CallExpression<'a>, callee_read: bool)
    where
        Self: Visit<'a>,
    {
        // In evaluation order: the callee, then the handle, then the variables
        // object - which is read where it is built, because an argument after it
        // can write a binding it captured. `fetchQuery(op, {a: x}, x = !0)`
        // builds `{a: undefined}` first.
        // `(function(){…})()` runs its body here and once: the branch a
        // function definition otherwise sits behind is the uncertainty about
        // whether anything calls it, and this call is the answer.
        // An IIFE's body runs after the arguments are evaluated, not before:
        // `(function(){…})(x = !0)` has made that write by the time anything in
        // the body reads `x`. A callee that is not invoked here is a definition
        // and is walked where it is written.
        let runs_here = invoked_directly(&call.callee);
        if !runs_here && !callee_read {
            self.visit_expression(&call.callee);
        }
        // Read where it is passed: the variables object built after it can
        // rebind the name the handle came from, and the call still sends what
        // that name held here.
        // Each argument's value as it is evaluated, for the parameters of a body
        // this call runs. Taken here rather than afterwards: `(function(x){…
        // })(y, y = void 0)` hands `x` the `y` of the moment it was read, and
        // reading them all at the end would hand it the one the second argument
        // installed.
        let mut passed: Vec<Option<Value>> = Vec::with_capacity(call.arguments.len());
        let mut handle = None;
        if let Some(argument) = call.arguments.first() {
            self.visit_argument(argument);
            handle = argument.as_expression().map(|e| self.settled(e));
            passed.push(argument_value(argument, &self.scopes, handle.clone()));
        }
        let handle = handle.as_ref();
        // The variables object is built property by property, and a later one
        // can write a binding an earlier one read: `{a: x, b: (x = !0, !0)}`
        // stores `undefined` in `a`. So each value is taken where it is written,
        // and the writes it makes land before the next is read.
        let snapshot = call
            .arguments
            .get(1)
            .and_then(Argument::as_expression)
            .and_then(|expression| self.snapshot_object(expression));
        let second = call.arguments.get(1).and_then(Argument::as_expression);
        if snapshot.is_none()
            && let Some(argument) = call.arguments.get(1)
        {
            self.visit_argument(argument);
        }
        if let Some(argument) = call.arguments.get(1) {
            let value = second.map(|expression| self.settled(expression));
            passed.push(argument_value(argument, &self.scopes, value));
        }
        // The second argument is evaluated HERE, though the call happens after
        // the arguments that follow it: one of those can point the name at
        // another object, and the call still receives the one this argument
        // named. Held under a name of this pass's own - no JS identifier has a
        // space in it - so a rebinding detaches it exactly as it detaches any
        // other alias, while a write through the name still reaches it.
        let held = second.map(|expression| format!(" variables@{}", expression.span().start));
        if let (Some(name), Some(expression)) = (&held, second)
            && snapshot.is_none()
        {
            let value = convert(expression, 0);
            self.scopes.bind(name, value);
        }
        // The arguments after it run before the call does, and one of them can
        // still reach an object the second argument only NAMES: `fetchQuery(op,
        // v, delete v.a)` hands Relay a `v` without `a`. A literal is not
        // reachable that way and was snapshotted where it was written.
        for argument in call.arguments.iter().skip(2) {
            self.visit_argument(argument);
            let value = argument
                .as_expression()
                .map(|expression| self.settled(expression));
            passed.push(argument_value(argument, &self.scopes, value));
        }
        if runs_here {
            // A spread stands for any number of arguments, so nothing after it
            // lines up with a parameter this pass can name.
            let spread = call
                .arguments
                .iter()
                .any(|argument| argument.as_expression().is_none());
            // A name that holds a recovered object is handed over as the object
            // itself, not as a copy of it: `(function (u) { delete u.a })(v)`
            // takes the key off the one object, and a snapshot of it would hide
            // that write from the call below.
            let passed = passed
                .into_iter()
                .zip(call.arguments.iter())
                .map(|(value, argument)| {
                    let name = match argument.as_expression() {
                        Some(Expression::Identifier(id)) => id.name.as_str(),
                        _ => return value,
                    };
                    let owner = self.scopes.alias_target(name, 0);
                    match self.scopes.resolve(&Value::Ref(owner.clone()), 0) {
                        Value::Object(_) | Value::Array(_) => Some(Value::Ref(owner)),
                        _ => value,
                    }
                })
                .collect();
            self.call_arguments = (!spread).then_some(passed);
            self.invoked = true;
            self.visit_expression(&call.callee);
            self.invoked = false;
            self.call_arguments = None;
        }
        if !self.is_operation_call(call, handle) && self.is_ambiguous_call(call, handle) {
            // A Relay call in a module that sends several operations, whose
            // handle names no module at all. It may be this operation's, and
            // dropping it silently would let another caller's site decide a key
            // this one might contradict. Counted, and treated as a site nothing
            // is known about.
            if !self.replaying {
                self.diag.ambiguous_call_sites += 1;
            }
            self.unreadable_sites += 1;
        }
        if self.is_operation_call(call, handle) {
            let vars = call.arguments.get(1).and_then(Argument::as_expression);
            if let Some(expression) = vars {
                self.variable_arguments.push(expression.span().start);
            }
            // `undefined` is a name like any other: a parameter or a local can
            // hold a whole variables object under it, and that is a site this
            // pass cannot read rather than one that writes nothing.
            let nullish = |v: &&Expression<'a>| match v {
                Expression::Identifier(id) if id.name.as_str() == "undefined" => {
                    self.scopes.lookup("undefined").is_none()
                }
                other => is_nullish_literal(other),
            };
            // `fetchQuery(op, ...args)` puts an unknown object in the variables
            // position rather than no object: it is a site whose keys cannot be
            // read, not one that writes none.
            let empty_spread = matches!(
                call.arguments.get(1),
                Some(Argument::SpreadElement(s))
                    if matches!(&s.argument, Expression::ArrayExpression(a) if a.elements.is_empty())
            );
            if call.arguments.len() > 1 && vars.is_none() && !empty_spread {
                if !self.replaying {
                    self.diag.unreadable_call_arguments += 1;
                }
                self.unreadable_sites += 1;
                return;
            }
            // No variables argument at all, or one written `null` / `undefined` /
            // `void 0`: either way the call sends an object carrying no key. That
            // is a site, and one that writes nothing - skipping it would let a
            // sibling call's object speak for an invocation that sends no key.
            let Some(vars) = vars.filter(|v| !nullish(v)) else {
                self.sites.push(SiteTree::new());
                return;
            };
            let value = snapshot
                .or_else(|| {
                    held.as_ref()
                        .and_then(|name| self.scopes.lookup(name).cloned())
                })
                .unwrap_or_else(|| convert(vars, 0));
            match self.variables_object(&value) {
                Some(tree) => self.sites.push(tree),
                // This call sends the operation and its variables object could
                // not be read, so nothing is known about which keys it writes.
                // `always` means no recovered site contradicts the key, and an
                // unread site cannot be shown not to.
                None => {
                    if !self.replaying {
                        self.diag.unreadable_call_arguments += 1;
                    }
                    self.unreadable_sites += 1;
                }
            }
        }
        // A helper handed a recovered object can do anything to it - delete a
        // key, overwrite one with `undefined` - and this pass reads no function
        // body it did not have to. The object stops being evidence. Relay's own
        // methods are the exception: their argument IS the request, read at the
        // point it is passed.
        // A body walked right here is not one this pass did not read: whatever
        // it does to the object is already in the scopes, so taking the object
        // out of evidence on top of that withdraws keys nothing touched.
        if !runs_here && !self.transports.is_transport(call, &self.loader_calls) {
            for argument in call.arguments.iter().filter_map(Argument::as_expression) {
                // `mutate(v.input)` hands over a part of a recovered object,
                // and what that body does to it is a change to the one object.
                // Which subtree came back changed is not something this pass
                // follows, so the owner stops being evidence. `mutate({value:
                // v})` hands the same object over one wrapper down.
                for name in handed_over(argument) {
                    self.stops_being_evidence(&name);
                }
            }
            // `v.clear()` reaches the same object `clear(v)` does: the receiver
            // is handed to a body this pass does not read, exactly like an
            // argument.
            if let Some(receiver) = callee_receiver(&call.callee) {
                self.stops_being_evidence(receiver);
            }
        }
    }

    /// Whether an expression is nullish beyond doubt: the two sentinels, and the
    /// name `undefined` where nothing in scope has shadowed it. A module that
    /// binds that name is another matter, and this pass has the scopes to ask.
    fn nullish(&self, expr: &Expression) -> bool {
        match expr {
            Expression::Identifier(id) if id.name.as_str() == "undefined" => {
                self.scopes.lookup("undefined").is_none()
            }
            Expression::ParenthesizedExpression(p) => self.nullish(&p.expression),
            other => nullish_sentinel(other),
        }
    }

    /// The parts of a class that run where it is written: what it extends, the
    /// computed keys of its members, its static blocks and the initializers of
    /// its static fields.
    fn visit_class_definition<'a>(&mut self, class: &oxc_ast::ast::Class<'a>) {
        use oxc_ast::ast::ClassElement as E;
        if let Some(super_class) = &class.heritage_expression() {
            self.visit_expression(super_class);
        }
        // Every computed name first, in source order, and only then the elements
        // that run where the class is written: JS evaluates all of the names
        // while it builds the class and runs the static parts after. Interleaved,
        // `class { static p = (x = !0); [(x = void 0)]() {} }` ended on the
        // cleared `x` where the runtime ends on the written one.
        for element in &class.body.body {
            if let Some(key) = computed_key(element) {
                self.visit_expression(key);
            }
        }
        for element in &class.body.body {
            match element {
                E::StaticBlock(block) => self.visit_static_block(block),
                E::PropertyDefinition(property) if property.r#static => {
                    if let Some(value) = &property.value {
                        self.visit_expression(value);
                    }
                }
                _ => {}
            }
        }
    }

    /// The parts that wait for something to call them: every method body, and
    /// the initializer of an instance field, which runs on `new`.
    fn visit_class_bodies<'a>(&mut self, class: &oxc_ast::ast::Class<'a>) {
        use oxc_ast::ast::ClassElement as E;
        for element in &class.body.body {
            match element {
                E::MethodDefinition(method) => {
                    self.visit_function(&method.value, oxc_syntax::scope::ScopeFlags::empty())
                }
                E::PropertyDefinition(property) if !property.r#static => {
                    if let Some(value) = &property.value {
                        self.visit_expression(value);
                    }
                }
                _ => {}
            }
        }
    }

    /// A recovered object handed somewhere this pass does not read stops
    /// answering for the keys it carries.
    ///
    /// See [`handed_over`] for the names one argument reaches.
    fn stops_being_evidence(&mut self, name: &str) {
        let owner = self.scopes.alias_target(name, 0);
        let carries_keys = matches!(
            self.scopes.resolve(&Value::Ref(owner.clone()), 0),
            Value::Object(_) | Value::Array(_)
        );
        if carries_keys {
            self.scopes.bind_assignment(&owner, Value::Unjudged);
        }
    }
}

impl<'a> CallSiteCollector<'a> {
    /// Walk something that runs only when its branch is taken, then join what it
    /// wrote with the value the path around it carries.
    fn in_branch(&mut self, walk_arm: impl FnOnce(&mut Self)) {
        self.scopes.enter_branch();
        walk_arm(self);
        self.scopes.leave_branch();
    }

    /// Walk a body that runs more than once, then walk it again with what the
    /// last pass left behind, until the bindings stop moving. The second reading
    /// is where a call after a write meets the write: `while (t) { fetchQuery(op,
    /// {a: x}); x = void 0 }` sends `a` on the first iteration and on no other.
    ///
    /// One reading back is not always enough - `while (t) { …{a: x}…; x = y; y =
    /// void 0 }` takes three iterations to reach the call that omits the key -
    /// so the body is read until a pass writes what the pass before it did, and
    /// a body still moving after [`MAX_PASSES`] is one whose calls this pass
    /// cannot claim to have read. Its diagnostics are counted once: a replay
    /// does not start another.
    fn read_until_it_settles(&mut self, walk_body: impl Fn(&mut Self)) {
        self.in_branch(|v| {
            walk_body(v);
            if v.replaying {
                return;
            }
            v.replaying = true;
            let sites_before = v.sites.len();
            let mut settled = false;
            for _ in 0..MAX_PASSES {
                let bindings = v.scopes.frames.clone();
                walk_body(v);
                if v.scopes.frames == bindings {
                    settled = true;
                    break;
                }
            }
            v.replaying = false;
            // Still moving, and a call inside it read values no pass here
            // reached. The sites it did recover are kept - they are real calls -
            // beside one that says the reading is incomplete.
            if !settled && v.sites.len() > sites_before {
                v.unreadable_sites += 1;
            }
        });
    }
}

impl CallSiteCollector<'_> {
    /// Read an object literal in source order, taking each value where it is
    /// written and letting the writes inside it land before the next is read.
    ///
    /// `None` for anything but a literal: a binding is resolved at the call, and
    /// there is nothing to interleave. The walk happens here rather than in the
    /// caller, so a property's own side effects are applied exactly once.
    fn snapshot_object(&mut self, expression: &Expression<'_>) -> Option<Value> {
        let Expression::ObjectExpression(object) = expression else {
            return None;
        };
        let pairs = accessor_pairs(object);
        let mut props = Vec::with_capacity(object.properties.len());
        // What the bodies of function-valued properties write, held back until
        // the object is built.
        let mut deferred: Vec<ArmExit> = Vec::new();
        for (property, paired) in object.properties.iter().zip(pairs) {
            match property {
                ObjectPropertyKind::ObjectProperty(p) => {
                    let key = static_key(&p.key);
                    // A computed key is an expression of its own, and it runs
                    // before the value beside it: `{[(x = void 0, "z")]: 1, a:
                    // x}` clears `x` before `a` reads it.
                    if p.key.is_computed()
                        && let Some(key) = p.key.as_expression()
                    {
                        self.visit_expression(key);
                    }
                    // The property's own expression runs first, writes and all,
                    // and what it leaves is the value stored: `{a: (x = void 0,
                    // x)}` stores the `x` the assignment just cleared. A
                    // function-valued one is the exception: building the object
                    // creates the function and does not run it, so `{f:
                    // function(){x = void 0}, a: x}` stores the `x` that still
                    // stands. What such a body writes is held back and joined
                    // once the object is built, where a later call could have
                    // made it.
                    match &p.value {
                        value if defines_a_function(value) => {
                            self.scopes.enter_branch();
                            self.visit_expression(value);
                            deferred.extend(self.scopes.take_branch());
                        }
                        // A class runs its static blocks and static field
                        // initializers where it is written and nothing else:
                        // the method bodies wait for a call, and an instance
                        // field for a `new`.
                        Expression::ClassExpression(class) => {
                            self.visit_class_definition(class);
                            self.scopes.enter_branch();
                            self.visit_class_bodies(class);
                            deferred.extend(self.scopes.take_branch());
                        }
                        value => self.visit_expression(value),
                    }
                    let value = accessor(property, paired).unwrap_or_else(|| self.hold(&p.value));
                    props.push(match key {
                        Some(key) => Prop::Key(key, value),
                        None => Prop::Unreadable,
                    });
                }
                ObjectPropertyKind::MethodProperty(p) => {
                    let key = static_key(&p.key);
                    if p.key.is_computed()
                        && let Some(key_expression) = p.key.as_expression()
                    {
                        self.visit_expression(key_expression);
                    }
                    // A method body does not run when the object is built, so
                    // what it writes is held back and joined once the object is
                    // built, where a later call could have made it.
                    self.scopes.enter_branch();
                    self.visit_function(&p.value, oxc_syntax::scope::ScopeFlags::empty());
                    deferred.extend(self.scopes.take_branch());
                    let value = accessor(property, paired).unwrap_or(Value::Dropped);
                    props.push(match key {
                        Some(key) => Prop::Key(key, value),
                        None => Prop::Unreadable,
                    });
                }
                ObjectPropertyKind::SpreadProperty(spread) => {
                    self.visit_expression(&spread.argument);
                    // A nullish source spreads nothing, the same as in
                    // `convert`. The name `undefined` is judged where the keys
                    // are classified, which is where the scopes are.
                    let value = match spreads_nothing(&spread.argument) {
                        true => Value::Object(Vec::new()),
                        false => self.spread_copy(&spread.argument),
                    };
                    props.push(Prop::Spread(value));
                }
            }
        }
        // Whether anything ever calls those bodies is not this pass's to say,
        // so what they wrote joins with the value the object was built from.
        if !deferred.is_empty() {
            self.scopes.join_all_arms(vec![deferred], false);
        }
        Some(Value::Object(props))
    }

    /// The value an expression has HERE, with every binding it names resolved,
    /// so a write further along the object cannot reach back into it.
    fn settled(&self, expression: &Expression<'_>) -> Value {
        match self.read_key(expression) {
            Some(value) => settle(&value, &self.scopes, 0),
            None => settle(&convert(expression, 0), &self.scopes, 0),
        }
    }

    /// What `v.a` reads, when `v` is an object this pass recovered and nothing
    /// in it can be hiding another write to that key.
    ///
    /// A member expression is otherwise a read this pass cannot follow, which is
    /// the right answer for a property off a parameter and the wrong one for a
    /// key of a literal written three lines up.
    fn read_key(&self, expression: &Expression<'_>) -> Option<Value> {
        let (base, path) = member_path(expression)?;
        // One step only: what a deeper path reads depends on objects this pass
        // may hold by reference, and `readable_property` answers for one level.
        let [key] = path.as_slice() else {
            return None;
        };
        let owner = self.scopes.alias_target(base, 0);
        let current = self.scopes.lookup(&owner)?;
        readable_property(current, key, &self.scopes)
    }

    /// What a spread copies: the source's own keys as they stand HERE, since
    /// `{...v}` reads them at the spread and a later `delete v.a` cannot reach
    /// what was already copied. One level only - the values it copied are
    /// references to the same objects, so a write through one of THOSE does
    /// reach the request.
    fn spread_copy(&mut self, expression: &Expression<'_>) -> Value {
        let source = self.hold(expression);
        match self.scopes.resolve(&source, 0) {
            Value::Object(props) => Value::Object(props.clone()),
            _ => source,
        }
    }

    /// The value the call will receive: a primitive settled where it is
    /// written, and an object kept as the object it NAMES.
    ///
    /// The difference is JS's: `{input: v}` stores a reference, so an argument
    /// after it can still delete a key from that object, while `{a: x}` stores
    /// what `x` held and a later write to `x` cannot reach it. The object is
    /// held under a name of this pass's own, so pointing `v` at another object
    /// detaches it the way it detaches any other alias, and a write through `v`
    /// still reaches what the call was given.
    fn hold(&mut self, expression: &Expression<'_>) -> Value {
        match expression {
            Expression::Identifier(id) => {
                let owner = self.scopes.alias_target(id.name.as_str(), 0);
                let carries_keys = matches!(
                    self.scopes.resolve(&Value::Ref(owner.clone()), 0),
                    Value::Object(_) | Value::Array(_)
                );
                if !carries_keys {
                    return self.settled(expression);
                }
                let held = format!(" held@{}", expression.span().start);
                self.scopes.bind(&held, Value::Ref(owner));
                Value::Ref(held)
            }
            // A list nested inside the one being snapshotted stores whatever
            // its elements name, references and all: `{items: [v]}` and a later
            // `delete v.a` take the key off `items[0]` too.
            Expression::ArrayExpression(array) => Value::Array(
                array
                    .elements
                    .iter()
                    .map(|element| match element {
                        ArrayExpressionElement::SpreadElement(_) => Value::Unjudged,
                        ArrayExpressionElement::Elision(_) => Value::MaybeUndefined,
                        other => match other.as_expression() {
                            Some(expression) => self.hold(expression),
                            None => Value::Unjudged,
                        },
                    })
                    .collect(),
            ),
            // A literal nested inside the one being snapshotted: its own
            // properties are values the call receives too, and an identifier
            // among them names an object just as the outer one does.
            Expression::ObjectExpression(object) => {
                let pairs = accessor_pairs(object);
                let mut props = Vec::with_capacity(object.properties.len());
                for (property, paired) in object.properties.iter().zip(pairs) {
                    match property {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            let key = static_key(&p.key);
                            let value =
                                accessor(property, paired).unwrap_or_else(|| self.hold(&p.value));
                            props.push(match key {
                                Some(key) => Prop::Key(key, value),
                                None => Prop::Unreadable,
                            });
                        }
                        ObjectPropertyKind::MethodProperty(p) => {
                            let key = static_key(&p.key);
                            let value = accessor(property, paired).unwrap_or(Value::Dropped);
                            props.push(match key {
                                Some(key) => Prop::Key(key, value),
                                None => Prop::Unreadable,
                            });
                        }
                        ObjectPropertyKind::SpreadProperty(s) => {
                            let value = match spreads_nothing(&s.argument) {
                                true => Value::Object(Vec::new()),
                                false => self.spread_copy(&s.argument),
                            };
                            props.push(Prop::Spread(value));
                        }
                    }
                }
                Value::Object(props)
            }
            _ => self.settled(expression),
        }
    }

    /// Bind a function's parameters, so a name the caller passes in resolves to a
    /// passthrough rather than to whatever the enclosing module bound it to.
    ///
    /// The minifier reuses one letter for both - `WAWebMexFetchNewsletterAdminInfoJob`
    /// memoises its operation handle into a module-level `e` and names the job
    /// function's parameter `e` too - so without this the inner `e` resolves to the
    /// outer `require` call and a plain passthrough reads as unjudged.
    fn bind_params(&mut self, params: &oxc_ast::ast::FormalParameters) {
        // `(function(x){…})(!0)` hands its parameters the values written at the
        // call, which is the one case where this pass knows what a caller
        // passed. Taken here so a body walked for any other reason keeps
        // reading its parameters as values from outside.
        let passed = std::mem::take(&mut self.call_arguments);
        // Every name the pattern introduces, destructured and rest included.
        // Leaving those unbound is not the same as binding them: an unbound name
        // falls through to the enclosing frames, so `function f({x})` inside a
        // module that also binds `x` would resolve the parameter to the module's
        // value and call a passthrough unconditional.
        for (index, item) in params.items.iter().enumerate() {
            // `function f(x = !0)` substitutes the default whenever the argument
            // is missing or `undefined`, so the binding is the default and not a
            // passthrough. Only for a plain `x`: with `function f({x} = {})` the
            // default is the object destructured, and what it yields for `x` is
            // another matter.
            let plain = matches!(
                &item.pattern,
                oxc_ast::ast::BindingPattern::BindingIdentifier(_)
            );
            let default = item
                .initializer
                .as_ref()
                .filter(|_| plain)
                .map(|d| convert(d, 0));
            for ident in item.pattern.get_binding_identifiers() {
                // A value the call passed, when this is that call's own body and
                // the parameter is a plain name: a destructured one is a shape
                // this pass does not take apart, and a missing argument leaves
                // the default or the `undefined` any call may have passed.
                // What the call passed for this position, when this is that
                // call's own body and the parameter is a plain name: a
                // destructured one is a shape this pass does not take apart.
                // A call this pass read but whose list stops short of this
                // position passed nothing here, which is the empty slot and not
                // the absence of a call: `(function (x = !0) {…})()` takes the
                // default and takes it exactly.
                let argument = passed
                    .as_ref()
                    .filter(|_| plain)
                    .map(|values| values.get(index).cloned().flatten());
                let value = match (argument, default.clone()) {
                    // `f(void 0)` and `f()` both take the default, which is what
                    // the empty slot says.
                    (Some(None), Some(default)) => default,
                    // No call to read: the parameter is the default on the
                    // calls that pass nothing and what the caller passed on the
                    // others. That other arm is defined and no more - the
                    // default rules `undefined` out, so a key holding the
                    // parameter is on the wire either way - and it carries no
                    // shape, because `function f(v = {a: !0})` says nothing
                    // about what `f({})` sends.
                    (None, Some(default)) => either(default, Value::Defined),
                    (Some(Some(passed)), Some(default)) => {
                        // A value that MAY be undefined is one of the two: the
                        // argument on the calls that pass something, the default
                        // on the calls that pass `undefined`. The runtime asks
                        // this, not the wire: a function argument is a value the
                        // default does not stand in for, however the JSON of a
                        // key holding one comes out.
                        match may_be_undefined(&passed, &self.scopes, 0) {
                            false => passed,
                            true => either(passed, default),
                        }
                    }
                    (Some(Some(passed)), None) => passed,
                    (Some(None), None) => Value::MaybeUndefined,
                    (None, None) => Value::Given,
                };
                self.scopes.bind(ident.name.as_str(), value);
            }
        }
        if let Some(rest) = &params.rest {
            // `function f(...t)` binds `t` to an array on every call, the empty
            // one included, so a key holding it is a key on the wire. What is in
            // it is another matter, and no caller shows that here.
            for ident in rest.rest.argument.get_binding_identifiers() {
                self.scopes.bind(ident.name.as_str(), Value::Defined);
            }
        }
    }

    /// Whether this call sends *this* operation: its handle argument resolves to
    /// a `require("<module>")`, or the caller has only one operation to send and
    /// so cannot be sending another.
    fn is_operation_call(&self, call: &CallExpression, handle: Option<&Value>) -> bool {
        if !self.transports.is_transport(call, &self.loader_calls) {
            return false;
        }
        let Some(handle) = handle else {
            return false;
        };
        references_module(handle, &self.module, &self.scopes, 0)
            || (self.sole_operation && !handed_in(call, handle, &self.scopes))
    }

    /// A Relay call in a module that sends more than one operation whose handle
    /// this pass could not tie to any module: it may or may not be ours.
    fn is_ambiguous_call(&self, call: &CallExpression, handle: Option<&Value>) -> bool {
        if !self.transports.is_transport(call, &self.loader_calls) {
            return false;
        }
        let Some(handle) = handle else {
            return false;
        };
        // The sole-operation shortcut has already claimed this call, unless the
        // handle came from outside the module or names none of it - in which
        // case it is as ambiguous as it would be in a module of many
        // operations.
        if self.sole_operation && !handed_in(call, handle, &self.scopes) {
            return false;
        }
        // Either the handle is not read whole, or one of the branches it CAN
        // take is this operation while another is not: `cond ? n("Ours") :
        // n("Other")` names a module on both sides and is still a call this
        // operation may be making. Neither case is knowledge about which keys
        // this operation sends, and `is_operation_call` has already said the
        // handle is not certainly ours.
        !every_branch_names_a_module(handle, &self.scopes, 0)
            || may_reference_module(handle, &self.module, &self.scopes, 0)
    }

    /// The variables object of a matched call, if the argument is one or resolves
    /// to one.
    fn variables_object(&mut self, value: &Value) -> Option<SiteTree> {
        match self.scopes.resolve(value, 0) {
            Value::Object(props) => {
                // A replay reads the same object a second time, so its
                // diagnostics go to a scratch that is thrown away: the first
                // reading counted them.
                let mut replayed = PresenceDiagnostics::default();
                let (tree, opaque) = if self.replaying {
                    classify_object_reporting(props, &self.scopes, &mut replayed, 0)
                } else {
                    classify_object_reporting(props, &self.scopes, self.diag, 0)
                };
                // A spread whose keys could not be enumerated may be supplying a
                // declared key this site never writes explicitly. Falling through
                // to the "no site wrote it" default would publish `conditional`,
                // which claims the client omits it; nothing here establishes that.
                self.opaque_paths.extend(opaque);
                Some(tree)
            }
            // `cond ? {…} : {…}` picks one object per call, so a key only one arm
            // writes is one the client can omit - which `merge_sites` says.
            Value::Either(a, b) => {
                // Cloned out of the borrow: `branch_object` needs `&mut self` for
                // the diagnostics, and the arms are shallow by construction.
                let (a, b) = (a.as_ref().clone(), b.as_ref().clone());
                let left = self.branch_object(&a);
                let right = self.branch_object(&b);
                match (left, right) {
                    (Some(l), Some(r)) => Some(merge_sites(l, r)),
                    // One arm is an object and the other could not be read, so
                    // what the call sends on that path is unknown. Publishing the
                    // readable arm alone would let it decide the operation by
                    // itself, which is the whole failure mode this guards.
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn branch_object(&mut self, value: &Value) -> Option<SiteTree> {
        match self.scopes.resolve(value, 0) {
            Value::Object(props) => {
                let mut replayed = PresenceDiagnostics::default();
                let (tree, opaque) = if self.replaying {
                    classify_object_reporting(props, &self.scopes, &mut replayed, 0)
                } else {
                    classify_object_reporting(props, &self.scopes, self.diag, 0)
                };
                self.opaque_paths.extend(opaque);
                Some(tree)
            }
            _ => None,
        }
    }
}

/// Presence for every declared variable of one operation.
///
/// `callers` is every module that depends on the operation, each with whether it
/// is that module's only operation. All of them, because `always` means "no
/// recovered call site contradicts this": a second job module sending the same
/// operation is evidence, and reading only the first would let an unconditional
/// claim stand on a partial view.
///
/// `arg_def_names` is authoritative for which keys exist - the same list
/// `variables_shape` is filtered by - so a key a call site writes that the
/// operation does not declare is not published, and a declared key no site
/// writes is answered rather than omitted.
pub(crate) fn variables_presence_with_transports(
    callers: &[(&str, bool)],
    transports: &crate::transport::Transports,
    module: &str,
    arg_def_names: &[String],
    diag: &mut PresenceDiagnostics,
    variable_arguments: &mut Vec<(usize, u32)>,
) -> BTreeMap<String, VariablePresenceNode> {
    // Not an early return: an operation whose `argumentDefinitions` this pass
    // could not read still has call sites, and the shape pass reads their
    // variables objects through the offsets collected below. There is simply no
    // name to publish a verdict for.
    let publish = !arg_def_names.is_empty();
    let mut merged: Option<SiteTree> = None;
    let mut unreadable_sites = 0usize;
    let mut opaque_paths: Vec<Opaque> = Vec::new();
    for (caller, (src, sole_operation)) in callers.iter().enumerate() {
        let alloc = Allocator::default();
        let ret = wa_oxc::parse_cjs(&alloc, src);
        let (hoisted, module_rewritten) = hoist_module_bindings(&ret.program);
        let scopes = Scopes {
            hoisted,
            module_rewritten,
            ..Scopes::default()
        };
        let mut collector = CallSiteCollector {
            transports,
            loader_calls: crate::transport::module_loader_calls(&ret.program),
            module: module.to_string(),
            sole_operation: *sole_operation,
            scopes,
            sites: Vec::new(),
            unreadable_sites: 0,
            opaque_paths: Vec::new(),
            invoked: false,
            suspends: false,
            suspend_on_await: false,
            suspended: 0,
            label: None,
            call_arguments: None,
            replaying: false,
            variable_arguments: Vec::new(),
            diag,
            decl_kind: None,
        };
        collector.visit_program(&ret.program);
        unreadable_sites += collector.unreadable_sites;
        opaque_paths.extend(collector.opaque_paths);
        variable_arguments.extend(collector.variable_arguments.iter().map(|at| (caller, *at)));
        // Every recovered site has to agree for a key to be `always`, so the sites
        // are folded rather than picked from - across callers as well as within one.
        for site in collector.sites {
            merged = Some(match merged {
                Some(acc) => merge_sites(acc, site),
                None => site,
            });
        }
    }

    if !publish {
        // No declared name to answer for, so the keys the sites wrote are the
        // whole answer - `align_with_shape` publishes exactly the ones the shape
        // recovered from those same calls. The no-call-site diagnostic stays out
        // of it: an operation with no variables has nothing to be silent about.
        let mut written = merged.unwrap_or_default();
        if unreadable_sites > 0 {
            for node in written.values_mut() {
                withdraw(node);
            }
        }
        return written;
    }

    let Some(mut merged) = merged else {
        // Only when nothing matched at all. A call whose argument could not be
        // read is a recovered call site, counted under its own reason: reporting
        // both would collapse the split between "the scan found no call" and
        // "the scan found one and could not read it", which is the whole point
        // of naming them separately.
        if unreadable_sites == 0 {
            diag.operations_without_call_site += 1;
        }
        return arg_def_names
            .iter()
            .map(|n| {
                (
                    n.clone(),
                    VariablePresenceNode::leaf(VariablePresence::Undetermined),
                )
            })
            .collect();
    };

    // A key under a path nothing could enumerate is a key no sibling site gets to
    // answer for: `{input: {...opts}}` beside `{input: {a: !0}}` says nothing
    // about whether `opts` carries `a`, and merging alone would call it omitted.
    for record in &opaque_paths {
        let mut node: Option<&mut VariablePresenceNode> = None;
        for step in &record.path {
            node = match (node, step) {
                (None, Step::Field(key)) => merged.get_mut(key),
                (Some(parent), Step::Field(key)) => parent.fields.get_mut(key),
                (Some(parent), Step::Item) => parent.items.as_deref_mut(),
                (None, Step::Item) => None,
            };
            if node.is_none() {
                break;
            }
        }
        // An empty path is the variables object itself, whose unwritten declared
        // keys are handled below rather than here.
        if let Some(node) = node {
            for (key, child) in node.fields.iter_mut() {
                if !record.written.contains(key) {
                    withdraw(child);
                }
            }
            if let Some(items) = node.items.as_deref_mut() {
                withdraw_children(items);
            }
        }
    }
    // The keys of the variables object itself that no site wrote, same rule one
    // level up: a spread nobody could read may be supplying them.
    let opaque_keys: Vec<&str> = opaque_paths
        .iter()
        .filter(|record| record.path.is_empty())
        .flat_map(|record| record.written.iter().map(String::as_str))
        .collect();
    let opaque_top = opaque_paths.iter().any(|record| record.path.is_empty());

    arg_def_names
        .iter()
        .map(|name| {
            let mut node = merged.remove(name).unwrap_or_else(|| {
                // Declared by the operation and written by no recovered site. That
                // is "not always" - unless a spread nobody could read might be
                // supplying it, in which case nothing at all is established.
                VariablePresenceNode::leaf(if opaque_top && !opaque_keys.contains(&name.as_str()) {
                    VariablePresence::Undetermined
                } else {
                    VariablePresence::Conditional
                })
            });
            if unreadable_sites > 0 {
                withdraw(&mut node);
            }
            (name.clone(), node)
        })
        .collect()
}

#[cfg(test)]
fn variables_presence(
    callers: &[(&str, bool)],
    module: &str,
    arg_def_names: &[String],
    diag: &mut PresenceDiagnostics,
    variable_arguments: &mut Vec<(usize, u32)>,
) -> BTreeMap<String, VariablePresenceNode> {
    variables_presence_with_transports(
        callers,
        &crate::transport::Transports::default(),
        module,
        arg_def_names,
        diag,
        variable_arguments,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODULE: &str = "WAWebFooQuery.graphql";

    /// Classify a caller body against one operation module, as the extractor does.
    fn presence_of(
        caller: &str,
        vars: &[&str],
    ) -> (BTreeMap<String, VariablePresenceNode>, PresenceDiagnostics) {
        let names: Vec<String> = vars.iter().map(|s| s.to_string()).collect();
        let mut diag = PresenceDiagnostics::default();
        let out = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        (out, diag)
    }

    /// The same, for a caller whose only `.graphql` dependency is this operation:
    /// the reading where a handle the pass cannot tie to a module is decided by
    /// elimination rather than by name.
    fn presence_of_sole(
        caller: &str,
        vars: &[&str],
    ) -> (BTreeMap<String, VariablePresenceNode>, PresenceDiagnostics) {
        let names: Vec<String> = vars.iter().map(|s| s.to_string()).collect();
        let mut diag = PresenceDiagnostics::default();
        let out = variables_presence(
            &[(caller, true)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        (out, diag)
    }

    fn at(tree: &BTreeMap<String, VariablePresenceNode>, key: &str) -> VariablePresence {
        tree.get(key)
            .unwrap_or_else(|| panic!("{key} missing from {tree:?}"))
            .presence
    }

    #[test]
    fn boolean_coercion_is_always_sent() {
        // The exact form of WAWebMexFetchAllNewslettersMetadataJob: an optional
        // chain coerced with `=== !0`, which cannot evaluate to `undefined`.
        let caller = r#"function f(t){return o("WAWebMexClient").fetchQuery(n("WAWebFooQuery.graphql"),{fetch_wamo_sub:(t==null?void 0:t.fetchWamoSub)===!0,fetch_status_metadata:!!(t==null?void 0:t.fetchStatusMetadata)})}"#;
        let (tree, _) = presence_of(caller, &["fetch_wamo_sub", "fetch_status_metadata"]);
        assert_eq!(at(&tree, "fetch_wamo_sub"), VariablePresence::Always);
        assert_eq!(at(&tree, "fetch_status_metadata"), VariablePresence::Always);
    }

    #[test]
    fn coalescing_takes_the_right_hand_side() {
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:t.x??!1,b:t.y??t.z,c:t.w||"d"})}"#;
        let (tree, _) = presence_of(caller, &["a", "b", "c"]);
        assert_eq!(
            at(&tree, "a"),
            VariablePresence::Always,
            "?? with a literal"
        );
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Conditional,
            "?? whose right side can itself be undefined"
        );
        assert_eq!(
            at(&tree, "c"),
            VariablePresence::Always,
            "|| with a literal"
        );
    }

    #[test]
    fn literals_and_locals_resolving_to_literals_are_always_sent() {
        // `type: u` where `u` is a ternary of two string literals, and `full: c`
        // where `c` is a comparison - both from WAWebMexFetchNewsletterJob.
        let caller = r#"function f(t){var u=r("W").isNewsletter(t)?"JID":"INVITE",c=u!=="INVITE",d={type:u,full:c,fixed:"x"};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),d)}"#;
        let (tree, _) = presence_of(caller, &["type", "full", "fixed"]);
        assert_eq!(at(&tree, "type"), VariablePresence::Always);
        assert_eq!(at(&tree, "full"), VariablePresence::Always);
        assert_eq!(at(&tree, "fixed"), VariablePresence::Always);
    }

    #[test]
    fn passthrough_of_a_possibly_undefined_value_is_conditional() {
        let caller = r#"function f(t,i){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:i.fetchViewerMetadata,b:t,c:i==null?void 0:i.k})}"#;
        let (tree, _) = presence_of(caller, &["a", "b", "c"]);
        assert_eq!(
            at(&tree, "a"),
            VariablePresence::Conditional,
            "property read"
        );
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Conditional,
            "bare binding"
        );
        assert_eq!(
            at(&tree, "c"),
            VariablePresence::Conditional,
            "lowered optional chain"
        );
    }

    #[test]
    fn conditional_spread_marks_its_keys_conditional() {
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,...(t.gate?{b:!0}:{}),...(t.other&&{c:!1})})}"#;
        let (tree, _) = presence_of(caller, &["a", "b", "c"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Conditional,
            "ternary spread"
        );
        assert_eq!(at(&tree, "c"), VariablePresence::Conditional, "&& spread");
    }

    #[test]
    fn an_ungated_spread_passes_its_keys_through() {
        let caller = r#"function f(t){var e={a:!0,b:t.x};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{...e,c:!1})}"#;
        let (tree, _) = presence_of(caller, &["a", "b", "c"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(at(&tree, "b"), VariablePresence::Conditional);
        assert_eq!(at(&tree, "c"), VariablePresence::Always);
    }

    #[test]
    fn unclassifiable_expression_is_undetermined_not_optional() {
        // A gate read through a function call: the key is written unconditionally
        // and the value could be anything, so nothing about presence is
        // established - and "undetermined" must not decay into "conditional",
        // which a consumer would read as licence to omit the key.
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{fetch_pinned_messages:o("G").isChannelMessagePinReadEnabled(),plain:!0})}"#;
        let (tree, diag) = presence_of(caller, &["fetch_pinned_messages", "plain"]);
        assert_eq!(
            at(&tree, "fetch_pinned_messages"),
            VariablePresence::Undetermined
        );
        assert_ne!(
            at(&tree, "fetch_pinned_messages"),
            VariablePresence::Conditional,
            "an unread expression is not evidence that the client omits the key"
        );
        assert_eq!(at(&tree, "plain"), VariablePresence::Always);
        assert_eq!(diag.operations_without_call_site, 0);
    }

    #[test]
    fn nested_object_keys_get_their_own_verdict() {
        let caller = r#"function f(t,a){var u="JID";return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{key:t,type:u,view_role:a}})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        let input = tree.get("input").unwrap();
        assert_eq!(
            input.presence,
            VariablePresence::Always,
            "the literal itself"
        );
        assert_eq!(input.fields["type"].presence, VariablePresence::Always);
        assert_eq!(input.fields["key"].presence, VariablePresence::Conditional);
        assert_eq!(
            input.fields["view_role"].presence,
            VariablePresence::Conditional
        );
    }

    #[test]
    fn list_element_keys_are_classified_under_items() {
        let caller = r#"function f(t){return o("C").commitMutation(n("WAWebFooQuery.graphql"),{input:[{id:t.id,fixed:!0}]})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        let item = tree["input"].items.as_ref().expect("list element node");
        assert_eq!(item.fields["fixed"].presence, VariablePresence::Always);
        assert_eq!(item.fields["id"].presence, VariablePresence::Conditional);
    }

    #[test]
    fn a_key_only_one_site_writes_is_conditional() {
        let caller = r#"function f(t){if(t)return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,b:!0});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!1})}"#;
        let (tree, _) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always, "written by both");
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Conditional,
            "one site only"
        );
    }

    #[test]
    fn a_call_for_another_operation_is_not_this_operations_site() {
        // Two operations sent from one module: matching on the method name alone
        // would let the other call's object decide this one's presence.
        let caller = r#"function f(t){o("C").fetchQuery(n("WAWebOtherQuery.graphql"),{a:t.x});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_declared_variable_no_site_writes_is_conditional() {
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(caller, &["a", "unwritten"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(at(&tree, "unwritten"), VariablePresence::Conditional);
    }

    #[test]
    fn a_second_caller_module_can_weaken_the_first() {
        // Two job modules sending one operation. Reading only the first would
        // publish `b` as `always` on a partial view, and `always` is the verdict a
        // consumer turns into a non-optional field.
        let first =
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,b:!0})}"#;
        let second = r#"function g(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!1})}"#;
        let names = vec!["a".to_string(), "b".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(first, false), (second, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Always, "written by both");
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Conditional,
            "the second caller does not write it"
        );
        assert_eq!(diag.operations_without_call_site, 0);
    }

    #[test]
    fn a_caller_with_no_site_does_not_hide_another_callers_evidence() {
        // A dependent module that sends nothing is not a site, so it must neither
        // weaken the verdict nor count as "no call site".
        let quiet = "function f(){return 1}";
        let live = r#"function g(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(quiet, false), (live, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(diag.operations_without_call_site, 0);
    }

    #[test]
    fn a_nested_key_only_one_site_writes_is_conditional() {
        // Absence is a verdict at every level, not only at the top: one site
        // writes `input.b`, the other writes `input` without it.
        let caller = r#"function f(t){if(t)return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{a:!0,b:!0}});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{a:!1}})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        let input = &tree["input"];
        assert_eq!(input.presence, VariablePresence::Always);
        assert_eq!(input.fields["a"].presence, VariablePresence::Always);
        assert_eq!(
            input.fields["b"].presence,
            VariablePresence::Conditional,
            "written by one site's input object and not the other's"
        );
    }

    #[test]
    fn a_conditionally_reassigned_binding_is_not_read_as_the_last_write() {
        // The scan has no control flow, so the assignment inside the branch would
        // otherwise stand as the value reaching the call.
        let caller = r#"function f(t){var v={};if(t){v={a:!0}}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(
            at(&tree, "a"),
            VariablePresence::Conditional,
            "one of the two values reaching the call does not write it"
        );
    }

    #[test]
    fn a_destructured_parameter_shadows_an_outer_binding() {
        // `x` is bound at module level AND destructured out of the parameter. The
        // parameter wins, and a parameter is a passthrough.
        let caller = r#"var x=!0;function f({x}){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_ternary_with_one_unreadable_arm_does_not_decide_alone() {
        // `cond ? {a: !0} : somethingUnreadable`: the readable arm cannot speak
        // for the call, because the other path may send something else entirely.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),t.flag?{a:!0}:t.other)}"#;
        let (tree, diag) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.unreadable_call_arguments, 1);
    }

    #[test]
    fn mutually_recursive_spreads_terminate() {
        let caller = r#"function f(){var a={...b},b={...a};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),a)}"#;
        let (tree, _) = presence_of(caller, &["k"]);
        assert!(tree.contains_key("k"), "the operation is still published");
    }

    #[test]
    fn a_later_write_replaces_an_earlier_one() {
        // JS object construction is ordered, so `{...base, a: !0}` is `a: !0`
        // whatever `base` said. Merging the two would publish a key the client
        // always sends as omissible, which is this dimension's own defect
        // pointing the other way.
        let caller = r#"function f(t){var base={a:t.maybe,b:t.maybe};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{...base,a:!0})}"#;
        let (tree, _) = presence_of(caller, &["a", "b"]);
        assert_eq!(
            at(&tree, "a"),
            VariablePresence::Always,
            "the explicit write after the spread is the value"
        );
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Conditional,
            "nothing overwrote what the spread said"
        );
    }

    #[test]
    fn a_logical_assignment_keeps_its_left_side_in_play() {
        // `x &&= !0` yields `x` when `x` is falsy, `undefined` included, so it is
        // not the same as assigning the literal.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:(t.x&&=!0),b:(t.y||=!0),c:(t.z=!0)})}"#;
        let (tree, _) = presence_of(caller, &["a", "b", "c"]);
        assert_eq!(
            at(&tree, "a"),
            VariablePresence::Conditional,
            "&&= can yield the left side"
        );
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Always,
            "||= yields the right side when the left is falsy"
        );
        assert_eq!(
            at(&tree, "c"),
            VariablePresence::Always,
            "a plain assignment is its right side"
        );
    }

    #[test]
    fn an_uninitialized_declaration_shadows_an_outer_binding() {
        // `var x` inside the function is a binding whose value is `undefined`,
        // not a reason to fall through to the module's `x`.
        let caller = r#"var x=!0;function f(){var x;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn every_array_element_contributes_to_the_item_shape() {
        // The item node describes all elements, so a key only one of them writes
        // is a key some element lacks.
        let caller = r#"function f(t){return o("C").commitMutation(n("WAWebFooQuery.graphql"),{input:[{a:!0,b:!0},{a:!1}]})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        let item = tree["input"].items.as_ref().expect("list element node");
        assert_eq!(item.fields["a"].presence, VariablePresence::Always);
        assert_eq!(
            item.fields["b"].presence,
            VariablePresence::Conditional,
            "the second element omits it"
        );
    }

    #[test]
    fn a_function_valued_property_is_not_on_the_wire() {
        // `JSON.stringify({a: () => !0})` is `{}`. A defined value is not the
        // same as a value that reaches the server.
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:function(){return!0},b:()=>!0,c:!0})}"#;
        let (tree, _) = presence_of(caller, &["a", "b", "c"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        assert_eq!(at(&tree, "b"), VariablePresence::Conditional);
        assert_eq!(at(&tree, "c"), VariablePresence::Always);
    }

    #[test]
    fn a_call_with_no_variables_argument_is_a_site_that_writes_nothing() {
        // Skipping it would let the sibling call's object speak for an
        // invocation that sends no key at all.
        let caller = r#"function f(t){if(t)return o("C").fetchQuery(n("WAWebFooQuery.graphql"));return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_module_binding_declared_after_the_closure_still_resolves() {
        // A closure resolves its free names when it runs, so the declaration
        // order in the source does not decide the verdict.
        let caller =
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}var x=!0;"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_unreadable_spread_leaves_unwritten_keys_undetermined() {
        // `fetchQuery(op, {...opts})`: nothing says whether `opts` supplies `a`
        // always, sometimes or never, so `conditional` would be a claim the
        // extractor cannot make. A key written explicitly is still definite.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{...t.opts,b:!0})}"#;
        let (tree, diag) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Always,
            "written after the spread, so the spread cannot reach it"
        );
        assert_eq!(diag.unreadable_spreads, 1);
    }

    #[test]
    fn a_computed_key_withdraws_what_came_before_it() {
        // `{a: !0, [k]: void 0}` drops `a` when `k` is `"a"`, so a key this pass
        // cannot read is not merely a key it fails to add.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,[t.k]:t.v,b:!0})}"#;
        let (tree, diag) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Always,
            "written after it, so out of its reach"
        );
        assert_eq!(diag.unreadable_keys, 1);
    }

    #[test]
    fn an_unreadable_array_element_withdraws_the_item_keys() {
        // A mixed array: the readable element cannot speak for the one this pass
        // has no way to enumerate.
        for caller in [
            r#"function f(t){return o("C").commitMutation(n("WAWebFooQuery.graphql"),{input:[{a:!0},t.other]})}"#,
            r#"function f(t){return o("C").commitMutation(n("WAWebFooQuery.graphql"),{input:[...t.extra,{a:!0}]})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["input"]);
            let item = tree["input"].items.as_ref().expect("list element node");
            assert_eq!(
                item.fields["a"].presence,
                VariablePresence::Undetermined,
                "{caller}"
            );
            assert_eq!(
                item.presence,
                VariablePresence::Always,
                "the element container is not a key and stays `always`"
            );
        }
    }

    #[test]
    fn withdrawing_keeps_a_list_element_container_always() {
        // `VariablePresenceNode::items` is `always` by construction and the linter
        // rejects anything else, so a withdrawal has to reach the element's KEYS
        // without moving the container itself.
        let caller = r#"function f(t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),t.opaque);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:[{a:!0}]})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        let item = tree["input"].items.as_ref().expect("list element node");
        assert_eq!(
            item.presence,
            VariablePresence::Always,
            "an unreadable sibling site must not make the document unpublishable"
        );
        assert_eq!(item.fields["a"].presence, VariablePresence::Undetermined);
    }

    #[test]
    fn a_compound_assignment_yields_a_primitive() {
        // `x += y` is a number or a string whatever `y` was, so the key is there.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{count:(t.x+=t.step),plain:(t.y=t.z)})}"#;
        let (tree, _) = presence_of(caller, &["count", "plain"]);
        assert_eq!(at(&tree, "count"), VariablePresence::Always);
        assert_eq!(
            at(&tree, "plain"),
            VariablePresence::Conditional,
            "a plain `=` is its right side"
        );
    }

    #[test]
    fn a_function_local_var_shadows_even_before_its_declaration() {
        // JS hoists `var x` to the top of the function as `undefined`, so a call
        // that runs before the declaration must not reach the module's `x`.
        let caller =
            r#"var x=!0;function f(){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});var x}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_var_declared_in_a_loop_header_shadows_from_the_top_of_the_function() {
        // The header is not the body: `for (var x ...)` hoists `x` into the
        // function exactly like a line above the loop, and a call that runs
        // before the loop must read that `undefined`, not the module's `x`.
        for header in [
            "for(var x=!0;;){}",
            "for(var x in t){}",
            "for(var x of t){}",
        ] {
            let caller = format!(
                r#"var x=!0;function f(t){{o("C").fetchQuery(n("WAWebFooQuery.graphql"),{{a:x}});{header}}}"#
            );
            let (tree, _) = presence_of(&caller, &["a"]);
            assert_eq!(
                at(&tree, "a"),
                VariablePresence::Conditional,
                "{header} declares `x` in the function"
            );
        }
    }

    #[test]
    fn a_straight_line_reassignment_replaces_rather_than_joins() {
        // Every invocation sends `a`; joining the two writes would publish it as
        // omissible and leave a consumer with the optional field this dimension
        // exists to remove.
        let caller = r#"function f(){var v={};v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_new_expression_is_not_evidence_the_key_survives() {
        // A constructed value is never `undefined`, but its `toJSON` decides
        // whether the key is serialized at all.
        let caller =
            r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:new t.X})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_block_scoped_binding_does_not_outlive_its_block() {
        // `let` belongs to the block that declares it, so the call reads the
        // outer `x`, which is `undefined`.
        let caller = r#"function f(){let x;{let x=!0}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_var_and_an_assignment_inside_a_block_outlive_it() {
        // `var` belongs to the function, and an assignment writes the binding
        // wherever it lives - neither disappears with the block.
        let caller =
            r#"function f(){{var v={a:!0}}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_destructured_local_shadows_an_outer_binding() {
        let caller = r#"var x=!0;function f(t){let{x}=t;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_site_with_no_item_shape_withdraws_the_other_sites_item_keys() {
        // One call sends a list literal, the other hands over a value this pass
        // cannot enumerate: the first cannot speak for the second's elements.
        let caller = r#"function f(t){if(t)return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:[{a:!0}]});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:t.other})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        let item = tree["input"].items.as_ref().expect("list element node");
        assert_eq!(item.fields["a"].presence, VariablePresence::Undetermined);
        assert_eq!(item.presence, VariablePresence::Always);
    }

    #[test]
    fn an_assignment_updates_the_binding_it_targets() {
        // `x` lives in the block, so the write has to land there: putting it in
        // the function frame left `lookup` reaching the block's older value.
        let caller = r#"function f(t){{let x=!0;x=t.x;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_update_expression_is_a_number() {
        // `x++` never yields `undefined`; at worst it is `NaN`, which serializes
        // as `null` with the key still on the wire.
        let caller =
            r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{count:t.n++})}"#;
        let (tree, _) = presence_of(caller, &["count"]);
        assert_eq!(at(&tree, "count"), VariablePresence::Always);
    }

    #[test]
    fn an_unreadable_call_is_not_a_missing_call_site() {
        // The two drop reasons answer different questions, so an operation whose
        // only call could not be read must not be reported as having none.
        let caller =
            r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),t.opts)}"#;
        let (tree, diag) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.unreadable_call_arguments, 1);
        assert_eq!(
            diag.operations_without_call_site, 0,
            "a call was found; it could not be read"
        );
    }

    #[test]
    fn a_catch_parameter_shadows_an_outer_binding() {
        let caller = r#"var x=!0;function f(){try{g()}catch(x){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn opacity_travels_out_of_a_spread_chain() {
        // The unreadable spread is one level in, so the outer site is not fully
        // known either: a declared key nothing wrote may still come from `opts`.
        let caller = r#"function f(t){var base={...t.opts};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{...base})}"#;
        let (tree, diag) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.unreadable_spreads, 1);
    }

    #[test]
    fn an_unresolvable_handle_in_a_multi_operation_module_is_not_ignored() {
        // The module sends more than one operation and this call's handle names
        // none of them, so it may be ours and may contradict the readable site.
        // Silently dropping it would let the readable one decide alone.
        let caller = r#"function f(t,h){o("C").fetchQuery(h,{a:t.x});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.ambiguous_call_sites, 1);
    }

    #[test]
    fn a_handle_a_call_produced_is_not_ours_by_elimination() {
        // One `.graphql` dependency says what the module REQUIRES and nothing
        // about what a helper hands back: `fetchQuery(select(t, n("X.graphql")),
        // …)` may be sending an operation chosen at run time. Read with the
        // shortcut ON, which is the only reading where the question arises.
        for caller in [
            r#"function f(t){return o("C").fetchQuery(select(t,n("WAWebFooQuery.graphql")),{a:!0})}"#,
            r#"function f(t){n("WAWebFooQuery.graphql");return o("C").fetchQuery(pick(t),{a:!0})}"#,
            // A helper whose own argument is a string reads as a call with a
            // name, and that name is not a module this pass can be sending -
            // whether it looks like a module name or not.
            r#"function f(){n("WAWebFooQuery.graphql");return o("C").fetchQuery(select("foo"),{a:!0})}"#,
        ] {
            let (tree, diag) = presence_of_sole(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
            assert_eq!(diag.ambiguous_call_sites, 1);
        }

        // A call handed more than the module name is not the require, whose
        // whole argument list IS that name, so it carries no name at all.
        let extra =
            r#"function f(t){return o("C").fetchQuery(select("WAWebFooQuery.graphql",t),{a:!0})}"#;
        let (tree, diag) = presence_of_sole(extra, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.ambiguous_call_sites, 1);

        // A helper carrying the name of ANOTHER `.graphql` module reads as that
        // module, so the call is one this operation is not in at all: skipped
        // rather than counted ambiguous, and the operation is left with no site.
        let other = r#"function f(){n("WAWebFooQuery.graphql");return o("C").fetchQuery(select("WAWebOtherQuery.graphql"),{a:!0})}"#;
        let (tree, diag) = presence_of_sole(other, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.operations_without_call_site, 1);

        // The memoised require the minifier writes is a call too, and that one
        // names its module, so the shortcut still reaches it.
        let required =
            r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, diag) = presence_of_sole(required, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(diag.ambiguous_call_sites, 0);
    }

    #[test]
    fn a_handle_that_is_sometimes_ours_is_ambiguous() {
        // `t ? n("Ours") : n("Other")` names a module on both sides, so it is
        // read whole - and one of the two is this operation, so the call may be
        // ours and may contradict the site that is.
        let caller = r#"function f(t){o("C").fetchQuery(t?n("WAWebFooQuery.graphql"):n("WAWebOtherQuery.graphql"),{a:t.x});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.ambiguous_call_sites, 1);
    }

    #[test]
    fn a_handle_naming_another_operation_is_still_skipped() {
        // Resolvable and not ours: that is knowledge, not ambiguity, so it must
        // not withdraw anything.
        let caller = r#"function f(t){o("C").fetchQuery(n("WAWebOtherQuery.graphql"),{a:t.x});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(diag.ambiguous_call_sites, 0);
    }

    #[test]
    fn a_handle_naming_another_operation_on_only_one_branch_is_ambiguous() {
        // `h ? n("Other.graphql") : h` is one branch per call: the branch that
        // names another operation says nothing about the branch that does not,
        // and that one may be ours. Reading the resolved half as the whole
        // handle would drop this site and let the readable one answer alone.
        let caller = r#"function f(t,h){o("C").fetchQuery(h?n("WAWebOtherQuery.graphql"):h,{a:t.x});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.ambiguous_call_sites, 1);
    }

    #[test]
    fn a_memoised_handle_for_another_operation_is_still_skipped() {
        // WA's own memoising shape, and the letter it memoises into is reused as
        // a parameter of the very function that reads it - the arrangement of
        // `WAWebACSServerProvider`. The ternary reads the binding its own other
        // branch writes, so it is that module however the letter resolves
        // later: known, not ours, and it withdraws nothing.
        let caller = r#"var e,s,u=e!==void 0?e:e=n("WAWebOtherQuery.graphql"),c=s!==void 0?s:s=n("WAWebFooQuery.graphql");function f(e,t){o("C").fetchQuery(u,{a:e.x});return o("C").commitMutation(c,{a:!0})}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(diag.ambiguous_call_sites, 0);
    }

    #[test]
    fn a_var_first_written_inside_a_branch_keeps_its_hoisted_undefined() {
        // `var x` is `undefined` from the top of the function, and the write is
        // in a branch the call can be reached without, so the path around it
        // sends no key.
        let caller = r#"function f(t){if(t)var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_logical_assignment_is_not_a_plain_one() {
        // `x &&= !0` leaves `x` undefined when it is falsy, so the binding it
        // writes is the whole expression, not its right side.
        for caller in [
            r#"function f(){var x;x&&=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#,
            r#"function f(t){var x;x||=t.y;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn a_local_function_declaration_shadows_the_module() {
        // The local `x` is a function wherever the call sits, and
        // `JSON.stringify` drops a key whose value is one.
        let caller = r#"var x=!0;function f(){function x(){}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_write_through_a_key_reaches_the_recovered_object() {
        // `WAWebBizCreateOrderJob` builds the variables object and then adds a
        // key to it under a gate, one level down. The literal alone answers for
        // neither the overwritten key nor the added one.
        let overwritten = r#"function f(){var v={a:!0};v.a=void 0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(overwritten, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        let added = r#"function f(t){var v={input:{b:!0}};t!=null&&(v.input.a=t);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(added, &["input"]);
        assert_eq!(at(&tree, "input"), VariablePresence::Always);
        let input = &tree["input"];
        assert_eq!(input.fields["b"].presence, VariablePresence::Always);
        assert_eq!(
            input.fields["a"].presence,
            VariablePresence::Conditional,
            "written only on the gated path"
        );
    }

    #[test]
    fn a_write_this_pass_cannot_follow_withdraws_the_object() {
        // A computed key names nothing publishable, so what the binding holds
        // afterwards is no longer the literal that was read.
        let caller = r#"function f(t){var v={a:!0};v[t.k]=1;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_call_inside_a_branch_reads_what_that_branch_wrote() {
        // The only invocation runs after the write, so `a` is on every request
        // this module sends - joining with the pre-branch `undefined` would
        // publish an optional field for a key the client never omits.
        let caller = r#"function f(t){var x;if(t){x=!0;o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn the_other_arm_does_not_read_what_this_one_wrote() {
        // Each arm is its own branch: the `else` runs on the path where the `if`
        // did not, so the write above it is not evidence for the call below.
        let caller = r#"function f(t){var x;if(t){x=!0}else{o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn the_right_side_of_an_assignment_runs_before_the_write() {
        // `x = fetchQuery(op, {a: x})` sends the `x` from before the assignment,
        // so binding first would read the call against its own result.
        let caller = r#"function f(){var x=!0;x=o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});return x}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_rest_parameter_is_an_array_on_every_call() {
        // Including the call that passes nothing, where it is the empty array -
        // never `undefined`, so the key is on the wire.
        let caller =
            r#"function f(...t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:t})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_explicitly_nullish_variables_argument_is_a_site_that_writes_nothing() {
        // `fetchQuery(op, void 0)` carries no key, which is knowledge - not the
        // same as an argument this pass could not read.
        for caller in [
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),void 0)}"#,
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),null)}"#,
        ] {
            let (tree, diag) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
            assert_eq!(diag.unreadable_call_arguments, 0);
        }
        // And a value that merely might be undefined at run time is still unread.
        let unread =
            r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),t.vars)}"#;
        let (tree, diag) = presence_of(unread, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.unreadable_call_arguments, 1);
    }

    #[test]
    fn an_unreadable_spread_nested_in_a_key_withdraws_that_key_across_sites() {
        // One site writes `{input: {...opts}}` and another `{input: {a: !0}}`.
        // Nothing says whether `opts` carries `a`, so the readable site does not
        // get to publish it as a key the client omits.
        let caller = r#"function f(t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{...t.opts}});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{a:!0}})}"#;
        let names = vec!["input".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(
            at(&tree, "input"),
            VariablePresence::Always,
            "the key itself is written by both"
        );
        assert_eq!(
            tree["input"].fields["a"].presence,
            VariablePresence::Undetermined,
            "the spread may be supplying it"
        );
        assert_eq!(diag.unreadable_spreads, 1);
    }

    #[test]
    fn a_fallback_handle_does_not_attribute_the_call_either() {
        // `h || n("WAWebFooQuery.graphql")` hands the call `h` whenever `h` is
        // there, so reading it as this operation's site would merge whatever `h`
        // sends into this operation's evidence - and this is the only site, so
        // its keys would come out `always`.
        for handle in [
            "h||n(\"WAWebFooQuery.graphql\")",
            "h??n(\"WAWebFooQuery.graphql\")",
            "h?n(\"WAWebFooQuery.graphql\"):h",
            "s(h,n(\"WAWebFooQuery.graphql\"))",
        ] {
            let caller = format!(
                r#"function f(t,h){{o("C").fetchQuery({handle},{{a:!0}});o("C").fetchQuery(n("WAWebOtherQuery.graphql"),{{a:t.x}})}}"#
            );
            let names = vec!["a".to_string()];
            let mut diag = PresenceDiagnostics::default();
            let tree = variables_presence(
                &[(caller.as_str(), false)],
                MODULE,
                &names,
                &mut diag,
                &mut Vec::new(),
            );
            assert_eq!(at(&tree, "a"), VariablePresence::Undetermined, "{handle}");
            assert_eq!(diag.ambiguous_call_sites, 1, "{handle}");
        }
    }

    #[test]
    fn a_fallback_handle_is_read_on_both_sides() {
        // `h || n("Other.graphql")` hands the call `h` whenever it is there, so
        // the branch naming another operation says nothing about the branch that
        // may be naming this one.
        for handle in [
            "h||n(\"WAWebOtherQuery.graphql\")",
            "h??n(\"WAWebOtherQuery.graphql\")",
        ] {
            let caller = format!(
                r#"function f(t,h){{o("C").fetchQuery({handle},{{a:t.x}});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{{a:!0}})}}"#
            );
            let names = vec!["a".to_string()];
            let mut diag = PresenceDiagnostics::default();
            let tree = variables_presence(
                &[(caller.as_str(), false)],
                MODULE,
                &names,
                &mut diag,
                &mut Vec::new(),
            );
            assert_eq!(at(&tree, "a"), VariablePresence::Undetermined, "{handle}");
            assert_eq!(diag.ambiguous_call_sites, 1, "{handle}");
        }
    }

    #[test]
    fn both_arms_of_an_if_leave_no_path_around_them() {
        // `var x; if (t) x = !0; else x = !1;` has no path on which `x` is still
        // undefined below, so joining each arm with the pre-branch value in turn
        // publishes an optional field for a key the client always sends.
        let caller = r#"function f(t){var x;if(t){x=!0}else{x=!1}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And one arm alone still joins: the other path reaches the call.
        let one = r#"function f(t){var x;if(t){x=!0}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(one, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_ternary_is_a_memo_only_when_its_test_asks_about_that_binding() {
        // `flag ? x : x = !0` reads a binding on one side and writes it on the
        // other, exactly like the memoised require - and sends `undefined` on
        // the `flag` path, which the require never does.
        let caller = r#"function f(t){var x;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:t?x:x=!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // The real shape, both spellings of the guard.
        for memo in ["x!==void 0?x:x=!0", "x===void 0?x=!0:x"] {
            let caller = format!(
                r#"function f(){{var x;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{{a:{memo}}})}}"#
            );
            let (tree, _) = presence_of(&caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always, "{memo}");
        }
    }

    #[test]
    fn a_local_class_declaration_shadows_the_module() {
        // Same as a local function: the name is a class where the call sits, and
        // `JSON.stringify` drops a key whose value is one.
        let caller = r#"var x=!0;function f(){class x{}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_closure_reads_what_the_module_leaves_behind() {
        // The module finishes initializing before anything calls `f`, so the
        // write below the function is the value the call sees - not the one
        // standing where the function is written.
        let caller = r#"var x=!0;function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}x=void 0;"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_call_that_is_handed_a_module_is_not_a_handle() {
        // `select(h, n("Other.graphql"))` may return `h`, and `h` may be this
        // operation: an unread call is unread whatever it is given.
        let caller = r#"function f(t,h){o("C").fetchQuery(s(h,n("WAWebOtherQuery.graphql")),{a:t.x});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.ambiguous_call_sites, 1);
    }

    #[test]
    fn a_write_through_an_alias_reaches_the_object_itself() {
        // `var w = v` is another name for one object, and the write goes through
        // to it: reading `v` afterwards has to see what `w` did.
        let caller = r#"function f(){var v={a:!0},w=v;w.a=void 0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_key_written_after_an_opaque_spread_is_still_written() {
        // `{...opts, a: !0}` writes `a` whatever `opts` holds. Only the keys the
        // site does NOT write are the ones the spread might be supplying.
        let caller = r#"function f(t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{...t.opts,a:!0}});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{a:!0,b:!0}})}"#;
        let names = vec!["input".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        let input = &tree["input"];
        assert_eq!(
            input.fields["a"].presence,
            VariablePresence::Always,
            "written explicitly by both sites, after the spread"
        );
        assert_eq!(
            input.fields["b"].presence,
            VariablePresence::Undetermined,
            "the first site may be supplying it through `opts`"
        );
    }

    #[test]
    fn an_unreadable_spread_inside_a_list_element_withdraws_the_element() {
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:[{...t.opts},{a:!0}]})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        let item = tree["input"].items.as_deref().expect("list element");
        assert_eq!(item.fields["a"].presence, VariablePresence::Undetermined);
    }

    #[test]
    fn both_arms_of_a_ternary_start_where_it_did() {
        // Only the alternate reaches the call, and on that path `x` is untouched.
        let caller = r#"function f(t){var x=!0;return t?x=void 0:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn what_one_function_writes_is_not_what_another_reads() {
        // `send` can be called without `init` ever having run, so walking `init`
        // must not leave its write standing for the call in `send`.
        let caller = r#"var x;function g(){x=!0}function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_destructuring_assignment_writes_the_names_it_names() {
        let caller = r#"function f(t){var x=!0;({x}=t);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_argument_runs_before_the_call_it_belongs_to() {
        // `{a: (x = void 0, !0), b: x}` evaluates `a` first, and `b` is the `x`
        // it left behind.
        let caller = r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:(x=void 0,!0),b:x})}"#;
        let (tree, _) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(at(&tree, "b"), VariablePresence::Conditional);
    }

    #[test]
    fn a_function_on_the_left_of_a_fallback_is_the_value() {
        // It is neither nullish nor falsy, so the right side never runs - and
        // `JSON.stringify` drops a key holding a function.
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:(function(){})||!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_lexical_loop_header_does_not_outlive_the_loop() {
        // `for (let x …)` binds `x` for the loop only: the call below reads the
        // outer one.
        let caller = r#"function f(){var x=!0;for(let x;!1;){}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_bound_undefined_is_a_name_like_any_other() {
        // `function f(undefined)` can be handed a whole variables object, so the
        // call is one this pass cannot read - not one that writes nothing.
        let caller = r#"function f(undefined){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),undefined)}"#;
        let (tree, diag) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.unreadable_call_arguments, 1);
    }

    #[test]
    fn a_parameter_with_a_default_is_the_default() {
        // JS substitutes it for a missing argument and for an explicit
        // `undefined` alike, so every call that gets here writes the key.
        let caller =
            r#"function f(t=!0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:t})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_named_function_expression_binds_its_own_name() {
        // Inside the body `x` is the function, not the module's boolean.
        let caller = r#"var x=!0;var f=function x(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_loop_body_runs_before_the_update() {
        // The first pass through the body has not seen `x = !0` yet, and this
        // one breaks out before a second.
        let caller = r#"function f(t){var x;for(;t;x=!0){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});break}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn one_switch_case_does_not_answer_for_another() {
        // `break` makes the cases exclusive: the call in the second runs on a
        // path where the first never wrote.
        let caller = r#"function f(t){var x;switch(t){case 0:x=!0;break;case 1:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_handler_reads_the_state_the_try_started_from() {
        // The block can throw before its last line, and that is the path the
        // handler runs on.
        let caller = r#"function f(t){var x;try{t();x=!0}catch(e){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_block_binds_its_lexical_names_for_the_whole_block() {
        // The closure is written above the `let`, and captures it all the same.
        let caller = r#"var x=!0;function f(){{var g=()=>o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});let x;g()}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_object_with_its_own_to_json_decides_its_own_serialization() {
        // `JSON.stringify` calls the hook and serializes what it returns, which
        // is a function body this pass does not read.
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,toJSON(){return{}}})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn an_argument_after_the_variables_object_is_too_late_to_change_it() {
        // `fetchQuery(op, {a: x}, x = !0)` builds `{a: undefined}` first.
        let caller = r#"function f(){var x;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x},x=!0)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_deleted_key_is_not_a_key() {
        // `delete v.a` takes it off the object, and the expression itself is
        // only the boolean saying so.
        let caller = r#"function f(){var v={a:!0};delete v.a;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_default_belongs_to_the_pattern_it_is_written_on() {
        // `function f({x} = {})` defaults the object, not `x`: called with no
        // argument, `x` is `undefined`.
        let caller =
            r#"function f({x}={}){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // A plain parameter still takes its own default.
        let plain =
            r#"function f(t=!0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:t})}"#;
        let (tree, _) = presence_of(plain, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_loop_body_runs_again_with_what_the_update_left() {
        // The first iteration sends `a`; every one after it does not.
        let caller = r#"function f(t){var x=!0;for(;t;x=void 0){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_for_of_header_rewrites_the_binding_it_names() {
        // `for (x of xs)` writes `x` once per element, and what the list holds
        // is not something this pass reads.
        let caller = r#"function f(t){var x=!0;for(x of t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_object_handed_to_a_helper_stops_being_evidence() {
        // `clear(v)` can delete a key or overwrite it with `undefined`, and this
        // pass reads no function body it did not have to.
        let caller = r#"function f(t){var v={a:!0};t.clear(v);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);

        // Relay's own method is not a helper: its argument IS the request.
        let sent = r#"function f(){var v={a:!0};o("C").fetchQuery(n("WAWebFooQuery.graphql"),v);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(sent, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_while_body_runs_again_with_what_it_wrote() {
        // The first iteration sends `a`; the write at the bottom of the body is
        // what every iteration after it reads.
        for caller in [
            r#"function f(t){var x=!0;while(t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});x=void 0}}"#,
            r#"function f(t){var x=!0;do{o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});x=void 0}while(t)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn a_function_called_again_reads_what_it_left() {
        // Same shape without the loop: the second invocation of `send` runs with
        // the `x` the first one cleared.
        let caller = r#"var x=!0;function f(){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});x=void 0}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_falsy_left_operand_of_and_is_the_value() {
        // `!1 && x` never evaluates `x`, so the key is `false` on every call.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!1&&t.x,b:!0&&t.x})}"#;
        let (tree, _) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Conditional,
            "a truthy left side hands the expression its right"
        );
    }

    #[test]
    fn a_module_write_inside_a_comma_expression_still_counts() {
        // The minifier writes initialization as one statement of many writes,
        // and a closure reads what all of them left.
        let caller = r#"var x=!0,e;function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}x=void 0,e=f;"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_function_reached_through_a_binding_is_still_the_value() {
        // `g || !0` selects `g`, which is truthy and which `JSON.stringify`
        // drops - the fallback never runs.
        let caller = r#"function f(){var g=function(){return!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:g||!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_property_is_read_where_it_is_written() {
        // `{a: x, b: (x = !0, !0)}` stores `undefined` in `a`: the write in `b`
        // comes after it. And the reverse order still lets `b` see the write.
        let caller = r#"function f(){var x;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x,b:(x=!0,!0)})}"#;
        let (tree, _) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        assert_eq!(at(&tree, "b"), VariablePresence::Always);

        let reversed = r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:(x=void 0,!0),b:x})}"#;
        let (tree, _) = presence_of(reversed, &["a", "b"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
        assert_eq!(at(&tree, "b"), VariablePresence::Conditional);
    }

    #[test]
    fn what_a_loop_iterates_is_evaluated_once() {
        // `for (let y of (x = !0, xs))` writes `x` before the first iteration
        // and never again, so the body's own write is what later iterations
        // read - a replay that re-ran the header would undo it.
        let caller = r#"function f(t){var x;for(let y of (x=!0,t)){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});x=void 0}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_strict_null_guard_is_not_a_memo() {
        // `undefined !== null` is true, so `x !== null ? x : x = !0` hands the
        // call an undefined `x` on the branch a memoised require never does.
        let caller = r#"function f(){var x,y=x!==null?x:x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:y})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // The loose form covers both nullish values, and is a memo.
        let loose = r#"function f(){var x,y=x!=null?x:x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:y})}"#;
        let (tree, _) = presence_of(loose, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_for_in_key_is_a_string_on_every_iteration() {
        // It is a property name, whatever this pass knows about the object.
        let caller = r#"function f(t){var k;for(k in t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:k})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_update_expression_writes_its_operand() {
        // `x++` leaves a number - `NaN` when it was not one, which serializes as
        // `null` with the key still there.
        let caller =
            r#"function f(){var x;x++;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_copied_binding_keeps_the_value_it_copied() {
        // `var y = x; x = !0` leaves `y` at what `x` held, not at what it holds.
        let caller = r#"function f(){var x,y=x;x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:y})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // An object is not copied, though: both names hold the one object, and a
        // write through either reaches it.
        let shared = r#"function f(){var v={a:!0},w=v;w.a=void 0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(shared, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_property_runs_its_own_writes_before_it_is_read() {
        // `{a: (x = void 0, x)}` stores the `x` the assignment just cleared.
        let caller = r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:(x=void 0,x)})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_initializer_runs_before_the_name_holds_anything() {
        // The call inside it sees the hoisted `undefined`, not the value the
        // statement is about to install.
        let caller = r#"function f(){var x=(o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x}),!0);return x}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_case_the_one_above_falls_into_reads_what_it_wrote() {
        // No `break`, so `case 1` runs after `case 0` as well as instead of it,
        // and on that path the write above it has happened.
        let caller = r#"function f(t){var x=!0;switch(t){case 0:x=void 0;case 1:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_handler_also_reads_what_the_block_wrote_before_it_threw() {
        // The throw is after the write here, so the handler sees the cleared
        // value on that path and the original on every earlier one.
        let caller = r#"function f(t){var x=!0;try{x=void 0;t()}catch(e){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_alias_keeps_the_object_it_was_given() {
        // `w` was handed the empty object; `v = {a: !0}` afterwards is a new
        // object `w` never saw, and reading `w` as `v` published a key the call
        // does not send.
        let caller = r#"function f(){var v={},w=v;v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),w)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_method_called_on_a_recovered_object_stops_it_being_evidence() {
        // `v.clear()` is a body this pass does not read, handed the same object
        // `clear(v)` would be.
        let caller = r#"function f(){var v={a:!0};v.clear();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_redeclaration_without_an_initializer_writes_nothing() {
        // `var x;` after `var x = !0` declares a name that is already there and
        // leaves its value alone - it does not reset it to `undefined`.
        let caller = r#"function f(){var x=!0;var x;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_computed_key_runs_before_the_value_beside_it() {
        // The key expression clears `x`, and the property after it reads what
        // the key left.
        let caller = r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{[(x=void 0,"z")]:!0,a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn the_right_side_of_a_logical_assignment_runs_only_sometimes() {
        // `x ||= (y = !0)` leaves `y` undefined whenever `x` is truthy.
        let caller = r#"function f(){var x=!0,y;x||=(y=!0);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:y})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_parameter_default_runs_only_when_the_argument_is_missing() {
        // Every call that passes `t` skips the default, and with it the write
        // the default makes.
        let caller = r#"function f(t=(z=!0)){var z;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:z})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_optional_call_may_not_run_its_arguments() {
        // `t?.(x = !0)` evaluates nothing at all when `t` is nullish.
        let caller = r#"function f(t){var x;t?.(x=!0);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn the_handle_is_read_where_it_is_passed() {
        // The first call is handed this operation and its variables object
        // rebinds `h` on the way; the call still sent ours, and the key it
        // leaves off the wire is this operation's evidence.
        let caller = r#"function f(t){var h=n("WAWebFooQuery.graphql");o("C").fetchQuery(h,{a:(h=n("WAWebOtherQuery.graphql"),void 0)});h=n("WAWebFooQuery.graphql");return o("C").fetchQuery(h,{a:!0})}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let tree = variables_presence(
            &[(caller, false)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_body_is_read_until_its_bindings_settle() {
        // Three iterations before the call stops sending `a`: the first two send
        // it, and one reading back would have called the key unconditional.
        let caller = r#"function f(t){var x=!0,y=!0;while(t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});x=y;y=void 0}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_left_operand_the_expression_keeps_is_the_value() {
        // `!0 || void 0` never evaluates its right side, and neither does
        // `0 ?? void 0`: deciding on the right operand made both omissible.
        for caller in [
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0||void 0})}"#,
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:0??void 0})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always);
        }
    }

    #[test]
    fn a_part_of_a_recovered_object_handed_over_withdraws_the_whole() {
        // `mutate(v.input)` can clear the key inside it, and which subtree came
        // back changed is not something this pass follows.
        let caller = r#"function f(t){var v={input:{a:!0}};t.mutate(v.input);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        assert_eq!(at(&tree, "input"), VariablePresence::Undetermined);
        assert!(
            tree["input"].fields.is_empty(),
            "an object this pass stopped reading answers for none of its keys"
        );
    }

    #[test]
    fn an_arm_that_returns_is_not_a_path_the_call_is_on() {
        // Every call that reaches the request took the other path, on which the
        // write inside the arm never happened.
        let caller = r#"function f(t){var x=!0;if(t){x=void 0;return}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And the same for the arm that does not return: with the returning one
        // gone, the other answers for the code after the statement alone.
        let both = r#"function f(t){var x;if(t){return}else{x=!0}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(both, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_to_json_that_cannot_be_called_is_an_ordinary_key() {
        // `JSON.stringify` consults the hook only when it is a function, so
        // `{toJSON: null}` serializes the keys beside it as written.
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,toJSON:null})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // A function under that name still decides the object's serialization.
        let hook = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,toJSON:function(){return{}}})}"#;
        let (tree, _) = presence_of(hook, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_later_argument_still_reaches_an_object_the_call_only_names() {
        // `v` is a reference, and the third argument runs before Relay is
        // called: the object it receives has no `a` in it.
        let caller = r#"function f(){var v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v,delete v.a)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn the_call_receives_the_object_the_argument_named() {
        // A later argument points `v` at another object, and the call still
        // sends the one argument two evaluated to.
        let empty = r#"function f(t){var v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v,(v={}))}"#;
        let (tree, _) = presence_of(empty, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And the other way round: the object the call receives is the empty
        // one, whatever the name holds by the time the call runs.
        let richer = r#"function f(t){var v={};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v,(v={a:!0}))}"#;
        let (tree, _) = presence_of(richer, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_binding_the_fallback_never_reaches_past_is_the_value() {
        // `x || void 0` with a truthy `x` never evaluates its right side, and
        // `x ?? void 0` with a zero never evaluates its own: the two operators
        // ask different questions of the same binding.
        for caller in [
            r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x||void 0})}"#,
            r#"function f(){var x=0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x??void 0})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always);
        }

        // And where the left side gives way, the right side still decides: a
        // zero is falsy, and a comparison is a boolean that is false half the
        // time.
        for caller in [
            r#"function f(){var x=0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x||void 0})}"#,
            r#"function f(t){var x=t===!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x||void 0})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn a_handler_reads_a_state_the_block_only_passed_through() {
        // The block clears `x` and puts it back; a throw between the two is the
        // path the handler runs on, and neither end of the block shows it.
        let caller = r#"function f(t){var x=!0;try{x=void 0;t();x=!0}catch(e){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_destructuring_default_runs_only_when_the_key_is_missing() {
        // The object supplies `x`, so the default beside it never runs and the
        // write inside it never happens.
        let caller = r#"function f(){var z;var {x=(z=!0)}={x:0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:z})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_nullish_spread_writes_nothing_and_withdraws_nothing() {
        // `{...null}` is a no-op in JS, not a source of keys this pass cannot
        // read: the key written beside it stands.
        let caller =
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,...null})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_nested_hook_decides_the_key_that_holds_it() {
        // `input.toJSON()` can return `undefined`, and then `input` itself is
        // not on the wire - not only the keys under it.
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{a:!0,toJSON:function(){}}})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        assert_eq!(at(&tree, "input"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_case_test_runs_before_the_body_that_matches() {
        // The first test is evaluated on the way to the second case, so its
        // write has happened by the time the call in that case runs.
        let caller = r#"function f(t){var x=!0;switch(1){case (x=void 0,0):break;case 1:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_null_binding_gives_way_to_the_coalescing_fallback() {
        // `null` is a key on the wire when it IS the value, and still what `??`
        // steps past: `x ?? void 0` with a null `x` is `undefined`, and the key
        // is gone.
        let coalesced = r#"function f(){var x=null;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x??void 0})}"#;
        let (tree, _) = presence_of(coalesced, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // Written straight, it is a key `JSON.stringify` writes as `null`.
        let plain =
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:null})}"#;
        let (tree, _) = presence_of(plain, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And it is falsy, so `||` steps past it to a right side that is there.
        let fallback = r#"function f(){var x=null;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x||!0})}"#;
        let (tree, _) = presence_of(fallback, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_inner_try_is_still_a_point_the_outer_handler_starts_from() {
        // The write that clears `x` happens inside a nested `try`, and the
        // outer handler is entered from there too.
        let caller = r#"function f(t){var x=!0;try{try{x=void 0;t()}finally{}x=!0}catch(e){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_bound_undefined_spreads_whatever_it_holds() {
        // `undefined` is a name, and a parameter of that spelling can hold an
        // object with keys of its own - including one that overwrites `a`.
        let caller = r#"function f(undefined){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,...undefined})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);

        // Unbound, it is the value it is named for, and spreads nothing.
        let bare = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,...undefined})}"#;
        let (tree, _) = presence_of(bare, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // The same one object deeper, where the keys are read against the same
        // scopes: a nested literal is not a place the name means something else.
        let nested = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{a:!0,...undefined}})}"#;
        let (tree, _) = presence_of(nested, &["input"]);
        assert_eq!(tree["input"].fields["a"].presence, VariablePresence::Always);

        let shadowed = r#"function f(undefined){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{a:!0,...undefined}})}"#;
        let (tree, _) = presence_of(shadowed, &["input"]);
        assert_eq!(
            tree["input"].fields["a"].presence,
            VariablePresence::Undetermined
        );
    }

    #[test]
    fn a_key_holding_an_object_holds_the_object_itself() {
        // `{input: v}` stores a reference, so the argument after it deletes a
        // key from the object the call receives.
        let deleted = r#"function f(){var v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:v},delete v.a)}"#;
        let (tree, _) = presence_of(deleted, &["input"]);
        assert_eq!(
            tree["input"].fields["a"].presence,
            VariablePresence::Conditional
        );

        // One literal deeper is the same rule: the name is what carries the
        // object, whatever it is nested inside.
        let deeper = r#"function f(){var v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{b:v}},delete v.a)}"#;
        let (tree, _) = presence_of(deeper, &["input"]);
        assert_eq!(
            tree["input"].fields["b"].fields["a"].presence,
            VariablePresence::Conditional
        );

        // Pointing the name at another object afterwards leaves the call with
        // the one it was given, which is the opposite error.
        let rebound = r#"function f(){var v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:v},(v={}))}"#;
        let (tree, _) = presence_of(rebound, &["input"]);
        assert_eq!(tree["input"].fields["a"].presence, VariablePresence::Always);
    }

    #[test]
    fn a_key_deleted_through_a_subscript_is_still_deleted() {
        // `v["a"]` names the key `v.a` does, and a subscript the pass cannot
        // read takes off a key that may be any of them.
        let literal = r#"function f(){var v={a:!0};delete v["a"];return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(literal, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        let computed = r#"function f(t){var v={a:!0};delete v[t];return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(computed, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_getter_is_not_the_function_it_is_written_as() {
        // `JSON.stringify` calls the getter and writes what it returns, which is
        // a body this pass does not read - not the function itself, whose key
        // would be dropped.
        let caller = r#"function f(){var v={get a(){return !0}};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_spread_variables_argument_is_a_site_that_was_not_read() {
        // `fetchQuery(op, ...args)` sends an object this pass cannot see, which
        // is not the same as sending one with no keys in it.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),...t)}"#;
        let (tree, diag) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.unreadable_call_arguments, 1);
    }

    #[test]
    fn a_do_while_body_runs_before_its_test() {
        // Every path through the statement runs the body once, so what it wrote
        // is what the code after it reads.
        let caller = r#"function f(t){var x;do{x=!0}while(t);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_try_with_no_handler_leaves_no_path_around_its_block() {
        // Nothing catches the throw, so reaching the call at all means the block
        // finished - and what it wrote is what the call reads.
        let caller = r#"function f(t){var x;try{x=!0}finally{}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_lexical_declaration_in_a_case_ends_with_the_switch() {
        // `let x` inside a case is the switch's binding, not the function's: the
        // call after the statement reads the outer one.
        let caller = r#"function f(t){var x=!0;switch(t){case 0:let x=void 0;break}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_rest_binding_is_a_container_the_destructuring_builds() {
        // `var {...x} = t` leaves an object on every path that gets past the
        // statement, whatever the object it was built from held.
        let caller = r#"function f(t){var {...x}=t;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // An ordinary extracted property is still a passthrough.
        let plain = r#"function f(t){var {x}=t;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(plain, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_spread_copies_the_keys_it_reads_where_it_reads_them() {
        // `{...v}` copies `v`'s own keys at the spread, so a later argument
        // deleting one of them cannot reach what was already copied.
        let copied = r#"function f(){var v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{...v},delete v.a)}"#;
        let (tree, _) = presence_of(copied, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // What it copied are references to the same objects, though: a write
        // through one of THOSE does reach the request.
        let shared = r#"function f(){var w={a:!0};var v={input:w};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{...v},delete w.a)}"#;
        let (tree, _) = presence_of(shared, &["input"]);
        assert_eq!(
            tree["input"].fields["a"].presence,
            VariablePresence::Conditional
        );
    }

    #[test]
    fn a_hook_that_cannot_be_called_withdraws_nothing_either() {
        // The opacity pass asked only for the name, so a `{toJSON: null}` beside
        // an unreadable spread took back the key written after it - which the
        // classification beside it had already decided is an ordinary key.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{input:{...t,a:!0,toJSON:null}})}"#;
        let (tree, _) = presence_of(caller, &["input"]);
        assert_eq!(tree["input"].fields["a"].presence, VariablePresence::Always);
    }

    #[test]
    fn a_declared_for_in_variable_is_a_property_name_too() {
        // The declaration has no initializer, but the header writes the name on
        // every iteration with a string.
        let caller = r#"function f(t){for(let k in t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:k})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_function_invoked_where_it_is_written_runs_there() {
        // The branch a function definition sits behind is the uncertainty about
        // whether anything calls it, and an IIFE answers that at the call.
        let caller = r#"function f(){var x;(function(){x=!0})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_call_after_a_return_is_not_a_call() {
        // Nothing after the `return` runs, so the object written there is not a
        // site and cannot weaken the one before it.
        let caller = r#"function f(){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0});return;o("C").fetchQuery(n("WAWebFooQuery.graphql"),{})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_setter_beside_a_getter_is_one_accessor() {
        // `JSON.stringify` reads the getter half, so the pair is what a getter
        // alone is: a body this pass does not read. Only a set-ONLY property
        // serializes as `undefined`.
        let pair = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{get a(){return !0},set a(v){}})}"#;
        let (tree, _) = presence_of(pair, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);

        let write_only =
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{set a(v){}})}"#;
        let (tree, _) = presence_of(write_only, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_finalizer_runs_from_wherever_the_block_left() {
        // A throw between the two writes runs the `finally` with `x` cleared,
        // and that is a path the call inside it is on.
        let inside = r#"function f(t){var x=!0;try{x=void 0;x=!0}finally{o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(inside, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // The code AFTER the statement is reached only by leaving the block
        // normally, so it reads what the block finished with.
        let after = r#"function f(t){var x=!0;try{x=void 0;x=!0}finally{}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(after, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_finalizer_that_declares_its_own_names_still_reads() {
        // The finalizer's block frame is gone by the time its writes are put
        // back, and a write recorded against it belongs to nothing this pass
        // can still read - not to whatever frame now sits at that index.
        let caller = r#"function f(t){var x=!0;try{t()}finally{let y=x;o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:y})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_rest_binding_holds_nothing_until_the_destructuring_runs() {
        // The initializer runs first, and the name is still the `undefined` it
        // was hoisted with while it does.
        let caller =
            r#"function f(t){var {...x}=(o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x}),t);}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_spread_of_nothing_in_the_variables_position_sends_nothing() {
        // `fetchQuery(op, ...[])` reaches Relay with one argument: a call that
        // sends no variables at all, which is a site rather than an unread one.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),...[])}"#;
        let (tree, diag) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        assert_eq!(diag.unreadable_call_arguments, 0);
    }

    #[test]
    fn a_case_that_left_is_not_one_the_next_falls_into() {
        // The `break` ends the case; the line after it is text rather than
        // code, and reading the case by its last line called that a
        // fallthrough.
        let caller = r#"function f(t){var x=!0;switch(t){case 0:x=void 0;break;t();case 1:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_test_below_the_matching_case_never_runs() {
        // `switch (0)` matches the first case and stops looking, so the write
        // inside the second case's test is one no execution makes before the
        // call in the first.
        let caller = r#"function f(){var x=!0;switch(0){case 0:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});break;case (x=void 0,1):break}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_update_through_a_key_writes_that_key() {
        // `v.a++` leaves a number - `NaN` here - and `JSON.stringify` writes it
        // as `null` with the key still there.
        let named = r#"function f(){var v={a:void 0};v.a++;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(named, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // Through a key this pass cannot name, the object stops being evidence
        // rather than keeping the value the increment replaced.
        let computed = r#"function f(t){var v={a:!0};v[t]++;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(computed, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_named_function_expression_is_its_own_name() {
        // Inside the body the name IS the function: truthy, so `x || !0` is the
        // function, and a key holding one is a key `JSON.stringify` drops.
        let caller = r#"function f(){return (function x(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x||!0})})()}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_finalizer_leaves_what_its_own_branches_left() {
        // The write is inside an `if` in the finalizer, so it has already joined
        // with the path around it: putting the raw write back afterwards would
        // undo the join that made it conditional.
        let caller = r#"function f(t){var y;try{t()}finally{if(t){y=!0}}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:y})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_handler_is_a_place_a_throw_comes_from_too() {
        // The handler clears `x` and puts it back; a throw in between runs the
        // finalizer with the cleared value, and neither end of the handler
        // shows it.
        let caller = r#"function f(t){var x=!0;try{t()}catch(e){x=void 0;t();x=!0}finally{o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_data_property_between_the_halves_breaks_the_accessor() {
        // `{get a(){…}, a: !0, set a(v){…}}` ends at a setter alone, because the
        // data property replaced the accessor the getter started - so the key
        // reads as `undefined` rather than through a getter.
        let broken = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{get a(){return !0},a:!0,set a(v){}})}"#;
        let (tree, _) = presence_of(broken, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // Written as the two halves of one accessor, it still serializes
        // through the getter.
        let whole = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{get a(){return !0},set a(v){}})}"#;
        let (tree, _) = presence_of(whole, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn an_update_through_an_accessor_reads_the_accessor() {
        // `v.a++` goes through the setter and the serialization goes back
        // through the getter, so what the key holds is still a body this pass
        // does not read - not the number an update leaves in a data property.
        let caller = r#"function f(){var v={get a(){return !0}};v.a++;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_set_only_property_stays_one_through_a_write() {
        // `v.a++` runs the setter and reads back through a getter the property
        // does not have, so the key is still `undefined` afterwards - not the
        // number an update leaves in a data property.
        let caller = r#"function f(){var v={set a(x){}};v.a++;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_spread_between_the_halves_breaks_the_accessor_too() {
        // The spread writes `a` over the accessor the getter started, so the
        // setter below it is a set-only property of its own.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{get a(){return !0},...{a:!0},set a(x){}})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // A spread that writes something else leaves the pair standing.
        let elsewhere = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{get a(){return !0},...{b:!0},set a(x){}})}"#;
        let (tree, _) = presence_of(elsewhere, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_function_in_a_key_is_replaced_by_the_number_an_update_leaves() {
        // A data property holding a function is not an accessor: `v.a++` leaves
        // `NaN` in it, and `JSON.stringify` writes that as `null` with the key
        // there - so the key is on the wire even though the function was not.
        let caller = r#"function f(){var v={a:function(){}};v.a++;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_spread_that_writes_nothing_leaves_the_accessor_standing() {
        // `...null` is a no-op, so the setter below it still completes the
        // getter above it.
        let nullish = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{get a(){return !0},...null,set a(x){}})}"#;
        let (tree, _) = presence_of(nullish, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);

        // A spread inside the spread source writes its keys too, and one of
        // them is the accessor's.
        let nested = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{get a(){return !0},...{...{a:!0}},set a(x){}})}"#;
        let (tree, _) = presence_of(nested, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn the_numeric_globals_are_numbers() {
        // `JSON.stringify` writes `NaN` and `Infinity` as `null`, key and all,
        // so a key holding one is on the wire.
        for caller in [
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:NaN})}"#,
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:Infinity})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always);
        }

        // Bound, the name is a name like any other and holds what it was given.
        let shadowed =
            r#"function f(NaN){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:NaN})}"#;
        let (tree, _) = presence_of(shadowed, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_suspended_body_does_not_run_at_the_call() {
        // A generator waits for `next()`, so nothing in it has happened by the
        // time the call returns. An async body has run as far as its first
        // `await` and no further.
        for caller in [
            r#"function f(){var x;(function*(){x=!0})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#,
            r#"function f(){var x;(async function(){await q();x=!0})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#,
            r#"function f(){var x;(async()=>{for await(var t of s)x=!0})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn an_async_body_runs_up_to_its_first_await() {
        // `(async () => {…})()` is not a deferred body: the call runs it in
        // place until the first `await`, so a write before that one has already
        // happened when the variables object is read.
        for caller in [
            r#"function f(){var x;(async function(){x=!0})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#,
            r#"function f(){var x;(async()=>{x=!0;await q()})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#,
            r#"function f(){var x;(async function(){if(t){x=!0}else{x=!0}await q()})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always);
        }
    }

    #[test]
    fn a_sequence_runs_up_to_the_await_inside_it() {
        // The minifier writes a run of statements as one comma expression, so
        // the suspension can sit partway through a statement: everything the
        // sequence evaluates before the `await` has run when the call returns.
        let before = r#"function f(){var x;(async function(){x=!0,await q()})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(before, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And what it evaluates after the `await` has not.
        let after = r#"function f(){var x;(async function(){q(),await q(),x=!0})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(after, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_expression_bodied_async_arrow_suspends_at_its_await() {
        // The concise body never reaches `visit_statements`, where the
        // suspension split lives. A write after the `await` has not run when
        // the call returns, and one before it has.
        let after = r#"function f(){var x;(async()=> (await q(), x=!0))();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(after, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        let before = r#"function f(){var x;(async()=> (x=!0, await q()))();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(before, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_await_below_the_prefix_still_suspends_it() {
        // The `await` is nested inside the `if`, and the write after that
        // statement is on the far side of the suspension all the same.
        let caller = r#"function f(){var x;(async function(){if(t){await q()}x=!0})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_nested_await_is_not_this_bodys_suspension() {
        // The `await` belongs to the inner async function, which is defined and
        // not called here: the outer body runs straight past it to the write.
        let caller = r#"function f(){var x;(async function(){var g=async function(){await q()};x=!0})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_list_stores_the_object_a_name_holds() {
        // `{items: [v]}` puts the object itself in the list, not a copy of it,
        // so a later `delete v.a` takes the key off `items[0]` before the
        // request is built.
        let caller = r#"function f(){var v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{items:[v]},delete v.a)}"#;
        let (tree, _) = presence_of(caller, &["items"]);
        let item = tree["items"].items.as_ref().expect("list element node");
        assert_eq!(item.fields["a"].presence, VariablePresence::Conditional);
    }

    #[test]
    fn a_fallback_answers_each_arm_of_its_left_side() {
        // `(t ? function(){} : !1) || !0` is the function when `t` holds, and a
        // key holding a function is one `JSON.stringify` leaves out. Reading
        // only the right operand called it unconditional.
        let caller = r#"function f(){var x=t?function(){}:!1;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x||!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // `??` asks the other question and reaches the same place: the `null`
        // arm gives way to the fallback, the defined one does not.
        let coalesced = r#"function f(){var x=t?null:function(){};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x??!0})}"#;
        let (tree, _) = presence_of(coalesced, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_getter_is_read_while_the_keys_below_it_are_written() {
        // `JSON.stringify` runs the getter as it serializes, and that body is
        // not one this pass reads: it may take `a` off the object before the
        // writing reaches it.
        let caller = r#"function f(){var v={get b(){delete this.a;return!0},a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(at(&tree, "b"), VariablePresence::Undetermined);

        // Above the getter is another matter: those keys are on the wire by the
        // time its body runs.
        let above = r#"function f(){var v={a:!0,get b(){return!0}};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(above, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_write_to_an_accessor_leaves_it_an_accessor() {
        // `v.a = !0` on a `set a(x){…}` runs the setter and installs nothing:
        // the property still reads as `undefined`, so there is no key. Same for
        // a getter, whose body answers the read however the setter was called.
        for caller in [
            r#"function f(){var v={set a(x){}};v.a=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={get a(){return q()},set a(x){}};v.a=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_ne!(at(&tree, "a"), VariablePresence::Always);
        }

        // A data property is replaced by the write, as it always was.
        let data = r#"function f(){var v={a:q()};v.a=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(data, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_getter_runs_where_its_key_was_first_written() {
        // `{get a(){…}, b: !0, set a(v){…}}` serializes `a` before `b`, however
        // far down the setter completing the accessor is: the getter's body has
        // run by the time `b` is written. Reading the accessor at the setter's
        // position put `b` above it.
        let caller = r#"function f(){var v={get a(){return!0},b:!0,set a(x){}};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "b"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_spread_does_not_take_away_the_getter_above_it() {
        // A spread may cover the accessor or may not, and where it does not the
        // getter still runs while everything below is written - the keys the
        // spread itself carries included.
        for caller in [
            r#"function f(){var v={get a(){return!0},...s,b:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={get a(){return!0},...null,b:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={get a(){return!0},...{b:!0}};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a", "b"]);
            assert_eq!(at(&tree, "b"), VariablePresence::Undetermined);
        }
    }

    #[test]
    fn a_function_declaration_is_the_function_from_the_top() {
        // A declaration is hoisted with its body, so the name IS the function
        // everywhere in the scope: `x || !0` is the function, and a key holding
        // one is not on the wire. Binding it as merely possibly-undefined took
        // the fallback and called the key unconditional.
        let caller = r#"function f(){function x(){}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x||!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_ne!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_spread_of_a_primitive_writes_nothing() {
        // A boolean or a number has no enumerable own property to copy, so the
        // spread is a no-op and the keys beside it stand. A string is not one of
        // those: `{..."ab"}` writes `0` and `1`.
        for caller in [
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,...!1})}"#,
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,...0})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always);
        }

        let string =
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,..."ab"})}"#;
        let (tree, _) = presence_of(string, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn an_arm_a_literal_test_never_takes_is_not_a_call_site() {
        // `if (!1) fetchQuery(…)` is a request the client never sends, so its
        // variables object says nothing about the operation. Merging it made a
        // key every real call writes look omissible.
        let dead = r#"function f(){if(!1)o("C").fetchQuery(n("WAWebFooQuery.graphql"),{});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(dead, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And the arm a literal test always takes is not a branch: the code
        // after the statement is on it and on no other path.
        let taken = r#"function f(){var x;if(!0)x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(taken, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // The `else` of a test that is never true is the path that runs.
        let otherwise = r#"function f(){var x;if(!1)x=void 0;else x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(otherwise, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_object_built_around_a_recovered_one_hands_it_over() {
        // `mutate({value: v})` reaches `v` as surely as `mutate(v)` does, and
        // what that body leaves behind is not something this pass reads.
        for caller in [
            r#"function f(){var v={a:!0};g({value:v});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={a:!0};g([v]);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={a:!0};g({t:{u:[v]}});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_ne!(at(&tree, "a"), VariablePresence::Always);
        }
    }

    #[test]
    fn a_getter_standing_on_an_earlier_key_runs_there() {
        // `{a: !0, get a(){…}, b: !0}` serializes `a` first, because that is
        // where the key was written, and the accessor standing on it by then is
        // the getter: its body runs before `b` is reached.
        let caller = r#"function f(){var v={a:!0,get a(){return!0},b:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a", "b"]);
        assert_eq!(at(&tree, "b"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_key_above_the_getter_keeps_its_verdict_through_a_later_write() {
        // `b` is written above the accessor, so it is on the wire before the
        // getter's body runs. A later write to it - by name or through a spread -
        // changes its value and not the point at which it was serialized.
        for caller in [
            r#"function f(){var v={b:!0,get a(){return!0},...{b:!0}};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={b:!0,get a(){return!0},b:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a", "b"]);
            assert_eq!(at(&tree, "b"), VariablePresence::Always);
        }
    }

    #[test]
    fn a_handle_from_outside_is_not_this_operation_by_elimination() {
        // One `.graphql` dependency says what a module requires and nothing
        // about what its callers hand it: `function d(e){fetchQuery(e, …)}`
        // sends whatever operation the argument names.
        let caller = r#"function m(t,n,r,o,a,i,l){function d(e){return o("WAWebRelayClient").fetchQuery(e,{a:!0})}}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let out = variables_presence(
            &[(caller, true)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(
            out["a"].presence,
            VariablePresence::Undetermined,
            "a handle the module did not require is not its operation"
        );
    }

    #[test]
    fn a_handle_from_outside_is_still_outside_behind_a_fallback() {
        // `fetchQuery(e || s, …)` sends the parameter whenever the caller
        // passed one, so the module's own operation on the other side of the
        // fallback does not make the call this operation's.
        let caller = r#"function m(t,n,r,o,a,i,l){var s=n("WAWebFooQuery.graphql");function d(e){return o("WAWebRelayClient").fetchQuery(e||s,{a:!0})}}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let out = variables_presence(
            &[(caller, true)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(out["a"].presence, VariablePresence::Undetermined);
    }

    #[test]
    fn a_bigint_test_is_read_like_any_other_literal() {
        // `0n` is the one falsy bigint, so the arm behind it is dead code and
        // the call written there is not one the client makes.
        let dead = r#"function f(){if(0n)o("C").fetchQuery(n("WAWebFooQuery.graphql"),{});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(dead, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And any other bigint is truthy, so the arm behind THAT one is the
        // path the code takes.
        let live = r#"function f(){var x;if(1n)x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(live, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_handle_naming_none_of_this_module_is_not_its_operation() {
        // `fetchQuery(e.handle, …)` reads a handle off something the caller
        // passed in. One `.graphql` dependency says what this module requires
        // and nothing about that, so the shortcut does not reach it.
        let caller = r#"function m(t,n,r,o,a,i,l){function d(e){return o("WAWebRelayClient").fetchQuery(e.handle,{a:!0})}}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let out = variables_presence(
            &[(caller, true)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(out["a"].presence, VariablePresence::Undetermined);
    }

    #[test]
    fn every_spelling_of_zero_is_the_falsy_bigint() {
        // `0x0n` and `0b0n` are the same value as `0n`, and the arm behind any
        // of them is dead code. Anything else is truthy and the arm runs.
        for zero in ["0n", "0x0n", "0b0n", "0o0n"] {
            let caller = format!(
                r#"function f(){{if({zero})o("C").fetchQuery(n("WAWebFooQuery.graphql"),{{}});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{{a:!0}})}}"#
            );
            let (tree, _) = presence_of(&caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always, "{zero}");
        }

        let truthy = r#"function f(){var x;if(0x10n)x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(truthy, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_key_takes_the_value_the_write_had_in_hand() {
        // `v.a = x; x = !0` stores the `undefined` `x` held at the assignment.
        // Following the name afterwards handed the key a value it never saw.
        let caller = r#"function f(){var v={},x;v.a=x;x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // An object still keeps its reference: a write through either name
        // reaches the one object.
        let shared = r#"function f(){var v={},w={};v.a=w;w.b=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(shared, &["a"]);
        assert_eq!(tree["a"].fields["b"].presence, VariablePresence::Always);
    }

    #[test]
    fn a_literal_settles_its_short_circuit() {
        // `!1 && fetchQuery(…)` runs nothing on the right, so there is no call
        // there to merge; `!1 || fetchQuery(…)` runs it on every path, which is
        // not a branch either.
        for caller in [
            r#"function f(){!1&&o("C").fetchQuery(n("WAWebFooQuery.graphql"),{});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#,
            r#"function f(){!0||o("C").fetchQuery(n("WAWebFooQuery.graphql"),{});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always);
        }

        // A left side this pass cannot read keeps the right on a branch.
        let unknown = r#"function f(){var x;t&&(x=!0);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(unknown, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn the_default_case_is_reached_after_every_test_has_run() {
        // A switch goes to `default` only when NO test matched, so a test
        // written below it has already run by the time its body does.
        let caller = r#"function f(){var x=!0;switch(t){default:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});break;case (x=void 0,1):break}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_invoked_body_runs_after_the_arguments() {
        // `(function(){…})(x = !0)` evaluates the argument first, so the write
        // has happened before anything in the body reads it.
        let caller = r#"function f(){var x;(function(){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})(x=!0)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_property_read_is_outside_wherever_it_sits_in_the_handle() {
        // `e.handle || s` sends the property read whenever it is there, and
        // `t ? e.handle : s` on the path where `t` holds. Reading only the
        // outermost expression missed every one of these.
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        for caller in [
            r#"function m(t,n,r,o,a,i,l){var s=n("WAWebFooQuery.graphql");function d(e){return o("WAWebRelayClient").fetchQuery(e.handle||s,{a:!0})}}"#,
            r#"function m(t,n,r,o,a,i,l){var s=n("WAWebFooQuery.graphql");function d(e){return o("WAWebRelayClient").fetchQuery(t?e.handle:s,{a:!0})}}"#,
            r#"function m(t,n,r,o,a,i,l){var s=n("WAWebFooQuery.graphql");function d(e){return o("WAWebRelayClient").fetchQuery(e.handle??s,{a:!0})}}"#,
            r#"function m(t,n,r,o,a,i,l){var s=n("WAWebFooQuery.graphql");function d(e){return o("WAWebRelayClient").fetchQuery((q(),e.handle),{a:!0})}}"#,
        ] {
            let out = variables_presence(
                &[(caller, true)],
                MODULE,
                &names,
                &mut diag,
                &mut Vec::new(),
            );
            assert_eq!(out["a"].presence, VariablePresence::Undetermined);
        }
    }

    #[test]
    fn a_default_reached_by_falling_through_ran_no_test_below_it() {
        // Two ways into `default`: no test matched, in which case every test
        // below it has run, or the case above fell into it, in which case none
        // of them has. The body sees both, so their writes join.
        let caller = r#"function f(){var x;switch(t){case 1:default:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});break;case (x=!0,2):break}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // With no case above it, the no-match path is the only way in, so the
        // tests below it have all run by the time the body does.
        let alone = r#"function f(){var x;switch(t){default:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});break;case (x=!0,2):break}}"#;
        let (tree, _) = presence_of(alone, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // A case above that always leaves cannot fall into it either.
        let breaks = r#"function f(){var x;switch(t){case 1:break;default:o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});break;case (x=!0,2):break}}"#;
        let (tree, _) = presence_of(breaks, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_logical_assignment_keeps_the_handle_it_may_already_hold() {
        // `e.handle ||= s` yields whatever `e.handle` held whenever that is
        // truthy, so the property read is as much a possible handle as the
        // module's own operation on the right.
        let caller = r#"function m(t,n,r,o,a,i,l){var s=n("WAWebFooQuery.graphql");function d(e){return o("WAWebRelayClient").fetchQuery(e.handle||=s,{a:!0})}}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let out = variables_presence(
            &[(caller, true)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(out["a"].presence, VariablePresence::Undetermined);
    }

    #[test]
    fn the_name_undefined_is_nullish_where_nothing_shadows_it() {
        // `undefined ?? (x = !0)` always runs its right side, so the write is
        // not one a path around it misses.
        let caller = r#"function f(){var x;undefined??(x=!0);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // A module that binds the name is another matter: what it holds is
        // whatever it was given.
        let shadowed = r#"function f(undefined){var x;undefined??(x=!0);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(shadowed, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_literal_test_picks_one_arm_of_a_ternary() {
        // `!1 ? void 0 : !0` is the second arm and nothing else, so the key it
        // holds is not one of two things.
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!1?void 0:!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And what the arm it takes writes is on every path.
        let writes = r#"function f(){var x;!0?x=!0:x=void 0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(writes, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_loop_a_literal_test_never_enters_is_not_a_call_site() {
        // `while (!1) …` runs its body no times at all. A `do…while` runs it
        // once whatever the test says, which is the case below it.
        let never = r#"function f(){while(!1)o("C").fetchQuery(n("WAWebFooQuery.graphql"),{});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(never, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        let once = r#"function f(){var x;do{x=!0}while(!1);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(once, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_ordinary_function_has_its_own_arguments() {
        // `arguments` is there on every call however few were passed, so a key
        // holding it is a key on the wire.
        let caller =
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:arguments})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // A parameter of that name shadows it, and what a caller passed is
        // another matter.
        let shadowed = r#"function f(arguments){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:arguments})}"#;
        let (tree, _) = presence_of(shadowed, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_class_declaration_is_the_class_below_it() {
        // `X || !0` is the class, which `JSON.stringify` drops, so the key is
        // not one the client sends. Reading the binding as merely possibly
        // undefined took the fallback and called it unconditional.
        let caller = r#"function f(){class X{}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:X||!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_ne!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_function_valued_property_is_built_and_not_run() {
        // Building the object creates the function and does not call it, so the
        // key beside it stores the value that still stands.
        let caller = r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:function(){x=void 0},a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // Once the object is built, whether anything calls that body is not
        // this pass's to say, and a later site reads it as either.
        let after = r#"function f(){var x=!0;o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:function(){x=void 0},a:x});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(after, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_for_loop_a_literal_test_never_enters_is_not_a_call_site() {
        // `for (; !1;) …` runs its body no times, and the update with it.
        let caller = r#"function f(){for(;!1;)o("C").fetchQuery(n("WAWebFooQuery.graphql"),{});return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_direct_call_hands_its_arguments_to_its_parameters() {
        // `(function(x){…})(!0)` is the one case where this pass knows what a
        // caller passed, so the parameter is that value and not a passthrough.
        let caller = r#"function f(){return(function(x){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})(!0)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // A parameter the call passes nothing for is `undefined` on every path.
        let missing = r#"function f(){return(function(x){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})()}"#;
        let (tree, _) = presence_of(missing, &["a"]);
        assert_ne!(at(&tree, "a"), VariablePresence::Always);

        // A spread stands for any number of arguments, so nothing after it
        // lines up with a parameter this pass can name.
        let spread = r#"function f(t){return(function(x){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})(...t)}"#;
        let (tree, _) = presence_of(spread, &["a"]);
        assert_ne!(at(&tree, "a"), VariablePresence::Always);

        // A body walked for any other reason still reads its parameters as
        // values from outside.
        let defined = r#"function f(){function g(x){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}g(!0)}"#;
        let (tree, _) = presence_of(defined, &["a"]);
        assert_ne!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_class_runs_its_static_parts_where_it_is_written() {
        // A static block runs when the class is evaluated, so what it writes IS
        // something the property beside it sees. Only method bodies are held
        // back, which is what a function-valued property gets.
        let caller = r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:class{static{x=void 0}},a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_class_in_a_block_stays_in_that_block() {
        // A class binds its name for the block that declares it. Hoisting it to
        // the function would shadow an outer name of the same spelling from the
        // top, which is not where it lives.
        let caller = r#"function f(){var X=!0;{class X{}}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:X})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // At the top of a function body there is no block to declare it in, and
        // the name below the declaration is the class.
        let own = r#"function f(){class X{}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:X||!0})}"#;
        let (tree, _) = presence_of(own, &["a"]);
        assert_ne!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_property_read_stays_read_through_a_binding() {
        // `var h = e.handle` carries the read into the binding, so the call
        // argument being a plain name does not make the handle this module's.
        let caller = r#"function m(t,n,r,o,a,i,l){function d(e){var h=e.handle;return o("WAWebRelayClient").fetchQuery(h,{a:!0})}}"#;
        let names = vec!["a".to_string()];
        let mut diag = PresenceDiagnostics::default();
        let out = variables_presence(
            &[(caller, true)],
            MODULE,
            &names,
            &mut diag,
            &mut Vec::new(),
        );
        assert_eq!(out["a"].presence, VariablePresence::Undetermined);
    }

    #[test]
    fn each_argument_is_read_where_it_is_evaluated() {
        // `(function(x){…})(y, y = void 0)` hands `x` the `y` of the moment it
        // was read. Reading the arguments after they had all run handed it the
        // one the second argument installed.
        let caller = r#"function f(){var y=!0;return(function(x){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})(y,y=void 0)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_default_stands_in_for_an_undefined_argument() {
        // JS substitutes a default for `undefined` and for no argument alike.
        for caller in [
            r#"function f(){return(function(x=!0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})(void 0)}"#,
            r#"function f(){return(function(x=!0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})()}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always);
        }

        // Not for `null`, which is a value the parameter keeps - and a key on
        // the wire, since `JSON.stringify` writes it.
        let null = r#"function f(){return(function(x=void 0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})(null)}"#;
        let (tree, _) = presence_of(null, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // An argument that may or may not be undefined is one of the two.
        let unknown = r#"function f(t){return(function(x=!0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})(t.maybe)}"#;
        let (tree, _) = presence_of(unknown, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_class_waits_for_a_call_and_a_new() {
        // A method body waits for a call and an instance field for a `new`, so
        // neither has run when the property beside the class is read.
        let method = r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:class{m(){x=void 0}},a:x})}"#;
        let (tree, _) = presence_of(method, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // A static block and a static field initializer run where the class is
        // written, and what they leave behind IS what the next property reads.
        for caller in [
            r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:class{static{x=void 0}},a:x})}"#,
            r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:class{static p=(x=void 0)},a:x})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn a_do_while_false_body_runs_once_and_does_not_come_back() {
        // `do {…} while (!1)` has no back edge, so what the body writes after
        // the call never reaches it. Replaying the body to a fixed point read
        // the second pass value at a call the second pass never makes.
        let caller = r#"function f(){var x=!0;do{o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});x=void 0}while(!1)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_parameter_default_is_not_what_every_caller_sends() {
        // `function f(v = {a: !0})` shows what ONE call sends, the one that
        // passes nothing. Reading the default as the parameter published the
        // key of a caller that hands in an object of its own.
        let caller =
            r#"function f(v={a:!0}){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn an_await_suspends_wherever_in_a_statement_it_sits() {
        // An `async` body stops at its first `await` and the module goes on, so
        // only what runs before that first suspension has happened when the
        // code below the call reads it. The `await` decides that, not the shape
        // of the statement holding it: here it is an argument in the middle of
        // a call, and the write beside it lands on either side.
        let before = r#"function f(){var x;(async function(){q(x=!0,await p())})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(before, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // What is ordered after that first `await` waits for a turn this pass
        // cannot place against the call below, so it is read as a write that
        // may or may not have landed rather than as one that has.
        let after = r#"function f(){var x=!0;(async function(){q(await p(),x=void 0)})();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(after, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_name_destructured_out_of_a_readable_source_aliases_what_it_took() {
        // `var {x} = {x: v}` hands `x` the object `v` names, so `delete x.a`
        // removes the key from the object the call sends. Binding the new name
        // to an unrelated unknown hid the write and published `a` as always.
        for caller in [
            r#"function f(){var v={a:!0};var{x}={x:v};delete x.a;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={a:!0};var[x]=[v];delete x.a;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn a_destructuring_this_pass_cannot_read_leaves_the_names_alone() {
        // Only a source whose keys are all readable says what a name holds: a
        // spread beside the key can overwrite it, and a property off a
        // parameter is not a shape this pass has.
        for caller in [
            r#"function f(t){var v={a:!0};var{x}=t.pair;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(t){var v={a:!0};var{x}={x:v,...t.extra};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Always);
        }
    }

    #[test]
    fn parentheses_around_an_argument_are_not_part_of_it() {
        // `f((void 0))` passes what `f(void 0)` passes, so the default still
        // stands in for it.
        let caller = r#"function f(){return(function(x=!0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})((void 0))}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_default_does_not_stand_in_for_a_function_argument() {
        // A default substitutes for `undefined` and for nothing else. A function
        // is a value the parameter keeps, and it is truthy, so `x && !0` is `!0`
        // on every call - even though a key holding the function itself would be
        // dropped from the JSON. Which of the two is asked matters here.
        let caller = r#"function f(){return(function(x=!0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x&&!0})})(function(){})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_computed_class_member_name_runs_where_the_class_is_written() {
        // The body of a method waits for a call, but the expression naming it
        // does not: it is evaluated as the class is defined, so what it writes
        // has happened when the property beside the class is read.
        for caller in [
            r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:class{[x=void 0](){}},a:x})}"#,
            r#"function f(){var x=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:class{[x=void 0]=1},a:x})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn a_call_that_stops_short_of_a_parameter_passed_nothing_there() {
        // A read call whose argument list ends before this position is not a
        // call this pass could not read: it passed nothing here, which is what
        // the default is for, so the parameter is the default and no more.
        let caller = r#"function f(){return(function(v={a:!0}){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)})()}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_destructured_var_outlives_the_block_it_is_written_in() {
        // `var` belongs to the function, so a write through the name after the
        // block still reaches the object the destructuring handed it. Binding it
        // where the block stands dropped it with the block.
        let caller = r#"function f(){var v={a:!0};{var{x}={x:v}}delete x.a;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_default_beside_a_destructured_name_does_not_hide_the_source() {
        // `{x = 1}` takes the default only where the property is missing or
        // `undefined`, and an object is neither, so `x` still names what the
        // source held.
        let caller = r#"function f(){var v={a:!0};var{x=1}={x:v};delete x.a;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_null_left_side_decides_an_and_on_its_own() {
        // `null && b` is `null` whatever `b` holds: the right side is not
        // evaluated. A key holding it is on the wire, because `JSON.stringify`
        // writes `null`, and a parameter holding it keeps it rather than taking
        // a default. Asking both sides and keeping the worse answer read the
        // right side where nothing reaches it.
        let key = r#"function f(t){var v=null;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:v&&t.u})}"#;
        let (tree, _) = presence_of(key, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        let default = r#"function f(t){var v=null;return(function(x=!0){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})})(v&&t.u)}"#;
        let (tree, _) = presence_of(default, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_throwing_arm_is_not_a_path_the_code_below_is_on() {
        // `if (t) { x = void 0; throw e }` ends the path it is on, exactly as a
        // `return` does, so the call written after the statement never reads
        // what that arm wrote.
        let caller = r#"function f(t){var x=!0;if(t){x=void 0;throw e}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // The handler is the other path, and it still sees the write: a `catch`
        // is entered from wherever the `try` threw.
        let caught = r#"function f(t){var x=!0;try{if(t){x=void 0;throw e}}catch(u){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(caught, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn an_optional_delete_takes_the_key_off_too() {
        // `delete v?.a` removes what `delete v.a` removes wherever `v` is there,
        // and a recovered object is. Rejecting the chain around the member left
        // the object standing and published a key the client takes off.
        for caller in [
            r#"function f(){var v={a:!0};delete v?.a;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={a:!0};delete v?.["a"];return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }

        // A key the chain cannot name may be any of them, the same as without
        // the chain.
        let computed = r#"function f(t){var v={a:!0};delete v?.[t.k];return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(computed, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn parentheses_around_a_delete_target_are_not_part_of_it() {
        // `delete (v.a)` and `delete (v?.a)` take off the key the same
        // expressions without the parentheses do.
        for caller in [
            r#"function f(){var v={a:!0};delete (v.a);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
            r#"function f(){var v={a:!0};delete (v?.a);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn a_call_after_an_if_that_leaves_on_both_arms_is_not_a_call() {
        // `if (t) { … throw } else { return … }` has no path around it, so the
        // call written after it is one the client never makes and its variables
        // object is not evidence about anything.
        let caller = r#"function f(t){if(t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0});throw e}else{return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_optional_subscript_is_not_read_when_the_base_is_nullish() {
        // `t?.[x = !0]` stops at the base, so the write inside the subscript is
        // one the path around the chain does not make.
        let caller = r#"function f(t){var x;t?.[x=!0];return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_body_that_breaks_leaves_before_the_update() {
        // The update runs between iterations, and `break` ends the loop without
        // one: `for (;; x = !0) { x = void 0; break }` ends on the `undefined`.
        let caller = r#"function f(){var x=!0;for(;;x=!0){x=void 0;break}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_logical_assignment_yields_what_the_name_already_held() {
        // `x ||= v` is `x` whenever `x` is truthy, so a truthy binding is what
        // the name keeps. Reading the left side as an unknown published a key
        // the client always sends as one it sometimes omits.
        let caller = r#"function f(){var x=!0;x||=void 0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // And the other way: an undefined binding takes the right side.
        let taken = r#"function f(){var x;x??=!0;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(taken, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // Read twice, the same statement must not nest itself: a loop body
        // settling built `x ?? !0 ?? !0` until the value was too deep to judge.
        let looped = r#"function f(t){var x;for(;t;){x??=!0;o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(looped, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn an_optional_call_still_evaluates_its_callee() {
        // `(x = !0, t.fn)?.()` reads the callee and then checks what it yields,
        // so the write in the callee has happened whether or not the call runs.
        let caller = r#"function f(t){var x;(x=!0,t.fn)?.();return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // What the call itself does stays behind the check.
        let inside = r#"function f(t){var x;t.fn?.(x=!0);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(inside, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_null_list_element_is_read_rather_than_unreadable() {
        // `[{a: !0}, null]` has an element carrying none of the item's keys,
        // which is a key the client omits and not a key nothing is known about.
        let caller = r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{items:[{a:!0},null]})}"#;
        let (tree, _) = presence_of(caller, &["items"]);
        let item = tree["items"].items.as_deref().expect("list element node");
        assert_eq!(item.fields["a"].presence, VariablePresence::Conditional);
    }

    #[test]
    fn a_serialization_hook_takes_every_key_beside_it() {
        // `JSON.stringify` asks the object for its own serialization before it
        // enumerates a single key, so where the hook is written among them
        // decides nothing: all of them go.
        for caller in [
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{toJSON(){return {}},a:!0})}"#,
            r#"function f(){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,toJSON(){return {}}})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        }
    }

    #[test]
    fn an_empty_list_runs_a_for_of_body_no_times() {
        // `for (const x of [])` is a body the client never runs, so a call
        // written there is not a site, exactly as under `while (!1)`.
        let alone =
            r#"function f(){for(const x of []){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{})}}"#;
        let (tree, diag) = presence_of(alone, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.operations_without_call_site, 1);

        // And it does not weaken the call that IS made.
        let beside = r#"function f(){for(const x of []){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{})}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(beside, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn every_computed_class_name_is_read_before_a_static_element_runs() {
        // JS evaluates all of a class's computed names while it builds the
        // class and runs the static parts after, so `static p = (x = !0)` above
        // a `[(x = void 0)]()` still ends on the value the static field wrote.
        let caller = r#"function f(){var x;return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{unused:class{static p=(x=!0);[(x=void 0)](){}},a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_continue_goes_to_the_update_rather_than_past_it() {
        // `continue` is the jump TO the update, so the next iteration reads what
        // it wrote. Only a `break` (or a `return`, or a `throw`) ends the loop
        // before it runs.
        let caller = r#"function f(t){var x=!0;for(;t;x=void 0){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});continue}}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn parentheses_around_an_iterable_are_not_part_of_it() {
        // `for (const x of ([]))` iterates the same empty list `of []` does.
        let caller = r#"function f(){for(const x of ([])){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{})}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_labelled_continue_names_which_loop_it_goes_round() {
        // `continue outer` from a loop written inside `outer` ends the inner
        // loop, so the inner update never runs and the call keeps reading what
        // stood before it.
        let inner = r#"function f(t,u){var x=!0;outer:for(;t;){for(;u;x=void 0){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});continue outer}}}"#;
        let (tree, _) = presence_of(inner, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // Named for the loop it is written in, it is the ordinary `continue`
        // that goes to that loop's own update.
        let same = r#"function f(t){var x=!0;outer:for(;t;x=void 0){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});continue outer}}"#;
        let (tree, _) = presence_of(same, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_read_of_a_recovered_key_is_the_value_written_there() {
        // `v.a` where `v` is a literal three lines up is the value that literal
        // wrote, not a read this pass cannot follow.
        let caller = r#"function f(){var v={a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:v.a})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // A spread beside the key can be supplying it, and a property off a
        // parameter is a shape this pass does not have. Both stay reads.
        for caller in [
            r#"function f(t){var v={a:!0,...t.extra};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:v.a})}"#,
            r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:t.a})}"#,
        ] {
            let (tree, _) = presence_of(caller, &["a"]);
            assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
        }
    }

    #[test]
    fn a_body_this_pass_read_answers_for_what_it_did() {
        // `(function (u) {…})(v)` is not a body this pass declined to read, so
        // the object is not taken out of evidence on top of reading it: what the
        // body does to it is in the scopes already.
        let empty = r#"function f(){var v={a:!0};(function(u){})(v);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(empty, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // Which means the write inside it has to reach the object: the argument
        // is handed over as the object itself and not as a copy of it.
        let clears = r#"function f(){var v={a:!0};(function(u){delete u.a})(v);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(clears, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // A body this pass does NOT read still takes it out of evidence.
        let helper = r#"function f(t){var v={a:!0};t.clear(v);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(helper, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
    }

    #[test]
    fn a_for_of_binding_takes_the_elements_of_a_list_written_here() {
        // `for (const x of [!0])` writes `x` with the list's own element, and
        // the zero-iteration path makes no call to read it.
        let caller = r#"function f(){for(let x of [!0])return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // Every element, because the body runs once for each: one that is not
        // there is a key the client omits.
        let mixed = r#"function f(){for(let x of [!0,void 0])return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(mixed, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // A list this pass cannot read leaves the binding alone.
        let unknown = r#"function f(t){for(let x of t.list)return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}"#;
        let (tree, _) = presence_of(unknown, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_list_element_is_read_where_the_list_is() {
        // The iterable is evaluated once, before any iteration, so a name
        // written inside the body cannot reach back into an element the loop
        // already read.
        let after = r#"function f(){var y;for(let x of [y]){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x});y=!0}}"#;
        let (tree, _) = presence_of(after, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // What the name held when the list was written is what the binding gets.
        let before = r#"function f(){var y=!0;for(let x of [y]){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(before, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);

        // An object element keeps its reference, so a write through the binding
        // reaches the object the call is handed.
        let object = r#"function f(){var v={a:!0};for(let x of [v]){delete x.a}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),v)}"#;
        let (tree, _) = presence_of(object, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn a_list_element_is_read_before_the_ones_after_it() {
        // The elements are evaluated left to right, so one that writes a binding
        // an earlier element read does not reach back into it: `[y, (y = !0, 1)]`
        // holds the `y` from before that write.
        let writes = r#"function f(){var y;for(let x of [y,(y=!0,1)]){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(writes, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);

        // And the same the other way: the first element is the value that stood
        // when it was written, whatever the second one does to the name.
        let clears = r#"function f(){var y=!0;for(let x of [y,(y=void 0,1)]){o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:x})}}"#;
        let (tree, _) = presence_of(clears, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Always);
    }

    #[test]
    fn a_spread_in_an_iterable_still_runs_its_operand() {
        // A spread is an element this pass cannot count, but the expression
        // inside it is evaluated where it is written, and what it writes is
        // there for the code below to read.
        let caller = r#"function f(t){var y=!0;for(let x of [...(y=void 0,t.list)]){}return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:y})}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Conditional);
    }

    #[test]
    fn no_call_site_is_undetermined_and_counted() {
        let (tree, diag) = presence_of("function f(){return 1}", &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.operations_without_call_site, 1);
    }

    #[test]
    fn a_self_referential_spread_terminates() {
        // `var e = {...e, a: !0}` resolves the spread back to the object being
        // built. Descending without a depth bound overflowed the stack, and an
        // extractor that aborts publishes nothing at all.
        let caller = r#"function f(){var e={...e,a:!0};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),e)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        assert!(tree.contains_key("a"), "the operation is still published");
    }

    #[test]
    fn an_unreadable_spread_withdraws_the_keys_before_it() {
        // `{a: !0, ...t.extra}` is not `a` plus unknown extras: a later spread
        // overwrites `a`, and it can overwrite it with `undefined`, which JSON
        // drops. Publishing `always` there would be the exact overstatement the
        // verdict must not make. A key written AFTER the spread wins, so it keeps
        // its verdict.
        let caller = r#"function f(t){return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0,...t.extra,b:!0})}"#;
        let (tree, diag) = presence_of(caller, &["a", "b"]);
        assert_eq!(
            at(&tree, "a"),
            VariablePresence::Undetermined,
            "written before a spread that could overwrite it"
        );
        assert_eq!(
            at(&tree, "b"),
            VariablePresence::Always,
            "written after the spread, so the spread cannot reach it"
        );
        assert_eq!(diag.unreadable_spreads, 1);
    }

    #[test]
    fn an_unreadable_call_argument_withdraws_the_operations_verdicts() {
        // Two sites, one of them a variables object that does not resolve. The
        // readable one alone cannot establish `always`: the other sends the same
        // operation and nothing is known about which keys it writes.
        let caller = r#"function f(t){o("C").fetchQuery(n("WAWebFooQuery.graphql"),t.opts);return o("C").fetchQuery(n("WAWebFooQuery.graphql"),{a:!0})}"#;
        let (tree, diag) = presence_of(caller, &["a"]);
        assert_eq!(at(&tree, "a"), VariablePresence::Undetermined);
        assert_eq!(diag.unreadable_call_arguments, 1);
    }

    #[test]
    fn a_binding_that_refers_to_itself_terminates() {
        let caller = r#"function f(){var e=e||{};var d={a:e};return o("C").fetchQuery(n("WAWebFooQuery.graphql"),d)}"#;
        let (tree, _) = presence_of(caller, &["a"]);
        // The verdict is not the point; terminating is.
        assert!(tree.contains_key("a"));
    }
}
