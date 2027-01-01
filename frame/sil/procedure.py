"""
Procedure and Control Flow Graph definitions for Frame SIL.

This module defines:
- Node: A basic block in the CFG
- Procedure: A function/method with its CFG
- ProcSpec: Procedure specification (pre/post conditions)
- Program: A complete program with all procedures

The CFG representation enables:
- Path-sensitive analysis
- Compositional analysis via procedure specs
- Inter-procedural analysis via call graph
"""

from dataclasses import dataclass, field
from typing import Any, Callable, List, Dict, Optional, Set, Tuple, Iterator
from enum import Enum, auto

from .types import Ident, PVar, Typ, Location
from .instructions import Instr, TaintKind, SinkKind
from .metadata import Annotation, ClassInfo


# =============================================================================
# Procedure Specification
# =============================================================================

def typed_spec_lookup(specs, recv_type: str, func_name: str, exact: bool,
                      by_name, receivers) -> Optional["ProcSpec"]:
    """Spec for `recv.method(...)` whose receiver has the declared type
    `recv_type`; `receivers(type)` names the spec keys for a type (Java:
    java_specs.type_spec_receivers).

    - A spec keyed on the type (`documentBuilder.parse` for DocumentBuilder)
      wins over any name-based match.
    - An `exact_class` spec (`Random.nextInt`) needs the receiver's runtime
      class to be known (`exact`); a value merely DECLARED Random may be a
      SecureRandom, and then nothing is reported.
    - Otherwise fall back to the name-based lookup (`by_name()`), except for a
      sink that needs no taint at all (`sink_args == []`): its name alone is
      not evidence once the receiver's type is known to be something else.
    """
    method = func_name.rsplit('.', 1)[1]
    for receiver in receivers(recv_type):
        spec = specs.get(f"{receiver}.{method}")
        if spec:
            return spec if (exact or not spec.exact_class) else None
    spec = by_name()
    if spec is not None and spec.is_sink and spec.sink_args == []:
        return None
    return spec


# `Call.receiver_type` values a frontend sets for a method call's receiver when it
# is not a declared type: RECEIVER_UNKNOWN for a receiver of unknown kind; any
# other kind ("Array", "module:crypto", ...) is what the frontend knows it is.
RECEIVER_UNKNOWN = "Unknown"


def _js_suffix_head(key: str) -> bool:
    from .frontends.javascript_frontend import _JS_SUFFIX_HEADS
    return key.split(".", 1)[0] in _JS_SUFFIX_HEADS


# Receivers through which a member call still reaches a global function
# (`window.setTimeout`); see ProcSpec.global_only.
GLOBAL_OBJECTS = frozenset({"window", "global", "globalThis"})


@dataclass
class ProcSpec:
    """
    Procedure specification for compositional analysis.

    This captures the contract of a procedure:
    - What must hold before the call (requires)
    - What holds after the call (ensures)
    - What the procedure modifies

    For library functions, this also captures security-relevant behavior:
    - Is this a taint source?
    - Is this a taint sink?
    - Does it sanitize input?
    - How does taint propagate through it?
    """

    # Pre-condition: what must hold before call
    # This is a Frame formula string
    requires: Optional[str] = None

    # Post-condition: what holds after call
    # This is a Frame formula string
    ensures: Optional[str] = None

    # Modified variables/locations
    modifies: Set[str] = field(default_factory=set)

    # =========================================================================
    # Security-specific specifications
    # =========================================================================

    # Is this function a taint source?
    # If set, the return value is tainted with this kind
    is_source: Optional[str] = None

    # Is this function a taint sink?
    # If set, arguments at specified positions flow to this sink
    is_sink: Optional[str] = None

    # Which argument positions are sinks (0-indexed)
    # Default: [0] (first argument)
    sink_args: List[int] = field(default_factory=lambda: [0])

    # Is this function a sanitizer?
    # List of sink kinds that the return value is sanitized for
    is_sanitizer: List[str] = field(default_factory=list)

    # Taint propagation: which argument indices propagate taint to return
    # If [0, 1], then if arg0 or arg1 is tainted, return is tainted
    taint_propagates: List[int] = field(default_factory=list)

    # Variadic propagation: every positional argument propagates taint to the return,
    # for calls with no fixed arity (str.format(*args), "".join(parts)); the receiver
    # still propagates through the usual receiver rule.
    taint_propagates_all: bool = False

    # Taint propagation to destination: which args propagate taint to dest (arg 0)
    # For functions like strncat(dest, src, n) - src taint flows to dest
    # If [1], then if arg1 is tainted, arg0 becomes tainted
    taint_to_dest: List[int] = field(default_factory=list)

    # Does this function propagate taint from receiver (self/this)?
    taint_from_receiver: bool = False

    # =========================================================================
    # Memory specifications
    # =========================================================================

    # The memory this function allocates ("heap": malloc and kin, "stack": alloca,
    # "mapped": mmap, "new" / "new_array": C++ new and new[]); "" when none.
    allocates: str = ""

    # The memory this function releases, by the kind that allocated it ("heap": free,
    # "mapped": munmap, "new": delete, "new_array": delete[]); "" when none.
    frees: str = ""

    # The argument position a deallocator releases. 0 for libc `free(p)` / `delete p`;
    # a wrapper that takes a context first releases a later one (`png_free(png_ptr, p)`
    # frees argument 1). Ignored unless `frees` is set.
    frees_arg: int = 0

    # Control may leave this function WITHOUT returning, on some path, and resume
    # elsewhere: an allocation wrapper that calls a longjmp-based error handler on
    # failure (libpng's `png_malloc` -> `png_error`). A struct field freed and not yet
    # reassigned when such a call is made dangles on that non-local exit, and the
    # object's later teardown frees it again (CWE-415). Distinct from `noreturn`,
    # which never returns at all.
    may_longjmp: bool = False

    # The argument an allocator stores the new memory through, when it does not return it
    # (posix_memalign(&p, ...) returns an error code); None when it returns the memory.
    allocates_via: Optional[int] = None

    # When this function returns null: "on_exhaustion" (only when memory runs out: malloc, strdup;
    # an unchecked dereference is the ordinary idiom and is not reported) or "normally" (as an
    # ordinary result: getenv of an unset variable, fopen of a missing file, strchr with no match;
    # dereferencing it on a path that did not exclude null is CWE-690).
    returns_null: str = ""

    # Does this function never return (exit, abort, longjmp)?
    noreturn: bool = False

    # Argument positions this function reads through as pointers (strlen(s), memcpy(d, s, n));
    # -1 for every argument (printf's varargs).
    dereferences: List[int] = field(default_factory=list)

    # Argument positions whose parameter is a size (`size_t`): memcpy's length, malloc's size.
    # A negative signed value passed there becomes a huge one (CWE-194/195).
    size_args: List[int] = field(default_factory=list)

    # The argument that selects the algorithm by a constant (Windows CryptoAPI ALG_ID); a weak one
    # (`windows_alg_ids` in specs/data/weak-algorithms.toml) makes the call a weak hash / cipher.
    algorithm_arg: Optional[int] = None

    # File-system race (CWE-367): the argument naming a file whose state this call checks
    # (`stat`, `access`), and the one naming a file this call opens or changes (`open`, `unlink`).
    checks_path: Optional[int] = None
    uses_path: Optional[int] = None

    # Arguments that are a cryptographic key: a literal there (or a variable holding one) is a
    # hard-coded key (CWE-321).
    key_args: List[int] = field(default_factory=list)

    # The position where an exec-style argument list starts (`execl(path, arg0, arg1, ..., NULL)`:
    # 1). When the program is a shell (`shells.toml`) and an argument is a command flag (`-c`),
    # the argument after it is a command line (a command sink). A single array argument there
    # (`execv(path, argv)`, `Runtime.exec(String[])`) is the vector itself, read the same way
    # when its elements are written out.
    argv_from: Optional[int] = None

    # A digest of some arguments (`digest_of`) is written into `digest_into` (an argument position;
    # None for the return value). A digest is as predictable as its input and carries nothing
    # else: only weak-random taint crosses it (`SHA256(raw, n, md)` with rand() bytes in raw).
    digest_of: List[int] = field(default_factory=list)
    digest_into: Optional[int] = None

    # =========================================================================
    # Structural weakness specifications
    #
    # These describe a property of the API itself rather than of a taint flow,
    # so the detectors that consult them are structural (they read the finished
    # CFG) instead of running during symbolic execution.
    # =========================================================================

    # Is discarding this function's return value a defect? (CWE-252)
    # Set only for APIs where the return is the ONLY failure signal and a
    # silent failure is a security event, for example the privilege-dropping
    # family. Most functions have a legitimately ignorable return, so the
    # default of False is the right one for nearly everything.
    return_must_be_checked: bool = False

    # Index of a POSIX permission-mode argument, if any (CWE-732).
    permission_mode_arg: Optional[int] = None

    # Does `permission_mode_arg` name a umask rather than a mode? A umask
    # CLEARS the bits it names, so the world-writable test inverts for it.
    permission_is_umask: bool = False

    # Index of a size argument allocated on the CALL STACK, if any (CWE-789).
    # Distinct from a heap allocation: the stack has a hard, small platform
    # limit, so an excessive constant here is provably unsatisfiable rather
    # than merely large.
    stack_allocation_size_arg: Optional[int] = None

    # Argument positions whose POINTEE the call fills with externally supplied
    # data (C input functions): the buffer of fgets/read/recv, the out-parameters
    # of scanf. `is_source` taints only the return value, but these functions are
    # normally called for their effect with the result ignored, so without this
    # the attacker data they deliver never becomes tainted.
    taint_out_args: List[int] = field(default_factory=list)

    # JavaScript: the call is not this spec's sink when argument `arg` is an object literal whose
    # property `key` is one of `values` (compared by the last part of the name written there):
    # js-yaml's `load(text, { schema: JSON_SCHEMA })` cannot construct objects.
    # {"arg": 1, "key": "schema", "values": [...]}
    safe_options: Dict[str, Any] = field(default_factory=dict)

    # A response sink that serialises an object or array literal as JSON (`res.send({ q })`,
    # Koa's `ctx.body = [x]`): such a value is not sent as HTML.
    json_for_literals: bool = False

    # A JSX attribute sink whose value is an object: the sink is this property's value
    # (React's `dangerouslySetInnerHTML={{ __html: x }}`).
    sink_property: str = ""

    # `res.render(view, data)`: argument 0 names a template, and only the values of argument 1
    # that template prints without escaping reach the sink (frame/sil/templates.py).
    renders_view: bool = False

    # A response sink whose body is HTML unless a keyword argument here gives a literal content type
    # that is not HTML (Django's `HttpResponse(body, content_type="application/json")`).
    content_type_kwargs: List[str] = field(default_factory=list)
    # ...or the argument at this position (ASP.NET's `Content(body, "application/json")`).
    content_type_arg: Optional[int] = None

    # A usage sink only when one of its arguments is one of these literals (`set_cookie(...,
    # secure=False)`, `cookie.setSecure(false)`): the call itself is fine otherwise.
    sink_if_arg_literal: List[str] = field(default_factory=list)

    # The sink kind decided by a literal argument (`setHeader("Access-Control-Allow-Origin", v)`
    # is a CORS sink, not header injection): {"arg": position, "kinds": {literal: sink kind}},
    # literals compared without regard to case.
    kind_by_arg_literal: Optional[Dict[str, Any]] = None

    # The sink kind for request data written under an object argument's key (`{ $where: ... }`
    # runs as JavaScript: `eval`), read from the call's `literal_reads` by key path.
    kind_by_key: Optional[Dict[str, str]] = None

    # The argument that names the algorithm as a string (`hashlib.new("md5")`,
    # `MessageDigest.getInstance("MD5")`, `Cipher.getInstance("DES/CBC/PKCS5Padding")`): a usage
    # sink only when that literal names a weak one (`specs/weak_algorithms.weak_algorithm`).
    algorithm_name_arg: Optional[int] = None

    # A usage sink not reported when a keyword argument is this literal (hashlib's
    # `usedforsecurity=False`, Python 3.9+: a hash documented as not used for security).
    safe_kwargs: Dict[str, str] = field(default_factory=dict)

    # The scanf format argument: a usage sink (CWE-120) only when that literal has an
    # unbounded `%s` / `%[` conversion (no field width).
    scanf_format_arg: Optional[int] = None

    # The result is the identity the credential at this argument proves (a verified token's
    # decoded claims, `jwt.decode(token, key)`): when the argument is the caller's own credential
    # or identity, so is the result (TaintKind.IDENTITY), never attacker text.
    identity_arg: Optional[int] = None

    # A usage sink only when a keyword argument has this literal (`verify=False`), or a dict-literal
    # keyword argument this entry (`options.verify_signature` = `False`).
    sink_if_kwarg: Dict[str, str] = field(default_factory=dict)

    # C/C++: writes an HTTP response header from its literal argument (`printf("Set-Cookie: ...")`
    # in a CGI program); its other arguments are the header's values.
    writes_headers: bool = False

    # Does this spec name a GLOBAL function (`setTimeout`, `eval`)? Frontends
    # match a dotless spec key against the last segment of a member call
    # (`models.sequelize.query` -> `query`); for a global function that would
    # make any same-named method a sink (`req.setTimeout(ms, cb)` is the HTTP
    # request timeout, not the timer that evaluates strings). When set, a
    # member call matches only through the global object (`window.eval`).
    global_only: bool = False

    # Index of a verification-callback argument, if any (CWE-295). Installing
    # a verifier is not itself a flaw -- `setHostnameVerifier(getVerifier())`
    # usually installs a stricter one -- so such a sink fires only when the
    # callback provably accepts everything (a lambda / anonymous class whose
    # every return is `true`, or a library object documented as permissive).
    permissive_callback_arg: Optional[int] = None

    # Is the flaw specific to this exact class, not to every subtype? A value
    # DECLARED `java.util.Random` may be a SecureRandom, so `Random.nextInt` is
    # only matched when the class is named at the call (`new Random().nextInt`,
    # name-based lookup), never through a receiver's declared type.
    exact_class: bool = False

    # =========================================================================
    # Additional metadata
    # =========================================================================

    # Human-readable description
    description: str = ""

    # Is this a pure function (no side effects)?
    is_pure: bool = False

    # Sink kinds that name the same injection: OS command sinks are spelled
    # `shell` in some specs and `command` in others, so a sanitizer for one
    # (`shlex.quote`: shell) must cover the other (`os.system`: command).
    _SANITIZER_KIND_FAMILIES = (frozenset({"shell", "command", "shell_command"}),)

    def __post_init__(self):
        if self.is_sanitizer:
            kinds = list(self.is_sanitizer)
            for family in self._SANITIZER_KIND_FAMILIES:
                if family & set(kinds):
                    kinds.extend(sorted(family - set(kinds)))
            self.is_sanitizer = kinds

    def is_taint_source(self) -> bool:
        """Check if this function is a taint source"""
        return self.is_source is not None

    def is_taint_sink(self) -> bool:
        """Check if this function is a taint sink. `resource_modify` is excluded: it is a structural
        marker that a call mutates a resource (read by the authorization-consistency check via the
        raw is_sink string), never a taint sink -- writing attacker data to a resource is normal and
        must not raise a finding on its own."""
        return self.is_sink is not None and self.is_sink != "resource_modify"

    def is_taint_sanitizer(self) -> bool:
        """Check if this function sanitizes taint"""
        return len(self.is_sanitizer) > 0

    def propagates_taint(self) -> bool:
        """Check if this function can propagate taint"""
        return len(self.taint_propagates) > 0 or self.taint_propagates_all or self.taint_from_receiver

    def propagating_indices(self, n_args: int) -> List[int]:
        """The argument indices that propagate taint to the return, for a call with `n_args`
        arguments: every argument when `taint_propagates_all`, else the fixed `taint_propagates`
        list, bounded to the arguments that are present."""
        if self.taint_propagates_all:
            return list(range(n_args))
        return [i for i in self.taint_propagates if 0 <= i < n_args]

    def is_allocator(self) -> bool:
        """Check if this function allocates memory (malloc, new, etc.)"""
        return bool(self.allocates)

    def is_deallocator(self) -> bool:
        """Check if this function frees memory (free, delete, etc.)"""
        return bool(self.frees)


# =============================================================================
# CFG Node
# =============================================================================

class NodeKind(Enum):
    """Kind of CFG node"""
    ENTRY = auto()        # Function entry point
    EXIT = auto()         # Function exit point
    NORMAL = auto()       # Normal basic block
    BRANCH = auto()       # Branch point (if/switch)
    JOIN = auto()         # Join point (merge of branches)
    LOOP_HEAD = auto()    # Loop header
    EXCEPTION = auto()    # Exception handler
    FINALLY = auto()      # Finally block


@dataclass
class Node:
    """
    A node in the Control Flow Graph.

    Each node is a basic block: a sequence of instructions with:
    - Single entry point (first instruction)
    - Single exit point (last instruction)
    - No branches in the middle

    Control flow is represented by successor/predecessor edges.
    """

    # Unique identifier within procedure
    id: int

    # Instructions in this basic block
    instrs: List[Instr] = field(default_factory=list)

    # Control flow edges
    succs: List[int] = field(default_factory=list)    # Successor node IDs
    preds: List[int] = field(default_factory=list)    # Predecessor node IDs

    # Exception handling edges
    exn_succs: List[int] = field(default_factory=list)  # Exception handler nodes

    # Node metadata
    kind: NodeKind = NodeKind.NORMAL
    label: Optional[str] = None  # Optional label for debugging

    # LOOP_HEAD nodes only: does the loop body contain a statement that can
    # transfer control out of the loop (break / return / throw / goto / yield)?
    # `break` has no SIL instruction, so the CFG alone cannot answer this; the
    # frontend records it from the parse tree. None means "not analysed", which
    # is what every other node carries, so a consumer must treat None as unknown.
    loop_body_can_exit: Optional[bool] = None

    def __str__(self) -> str:
        lines = [f"Node {self.id} ({self.kind.name}):"]
        for instr in self.instrs:
            lines.append(f"  {instr}")
        if self.succs:
            lines.append(f"  -> {self.succs}")
        return "\n".join(lines)

    def add_instr(self, instr: Instr) -> None:
        """Add an instruction to this node"""
        self.instrs.append(instr)

    def add_succ(self, node_id: int) -> None:
        """Add a successor edge"""
        if node_id not in self.succs:
            self.succs.append(node_id)

    def add_pred(self, node_id: int) -> None:
        """Add a predecessor edge"""
        if node_id not in self.preds:
            self.preds.append(node_id)

    def is_empty(self) -> bool:
        """Check if this node has no instructions"""
        return len(self.instrs) == 0

    def first_instr(self) -> Optional[Instr]:
        """Get the first instruction"""
        return self.instrs[0] if self.instrs else None

    def last_instr(self) -> Optional[Instr]:
        """Get the last instruction"""
        return self.instrs[-1] if self.instrs else None


# =============================================================================
# Procedure
# =============================================================================

@dataclass
class Procedure:
    """
    A procedure (function/method) in SIL.

    Contains:
    - Signature (name, parameters, return type)
    - Local variables
    - Control flow graph (CFG)
    - Specification (for compositional analysis)
    """

    # Procedure name (fully qualified)
    name: str

    # Parameters with types
    params: List[Tuple[PVar, Typ]] = field(default_factory=list)

    # Return type (None for void)
    ret_type: Optional[Typ] = None

    # Local variables
    locals: Dict[str, Typ] = field(default_factory=dict)

    # Control flow graph
    nodes: Dict[int, Node] = field(default_factory=dict)
    entry_node: int = 0
    exit_node: int = -1

    # Specification
    spec: ProcSpec = field(default_factory=ProcSpec)

    # Source location
    loc: Optional[Location] = None

    # Additional metadata
    is_method: bool = False           # Is this a method (has self/this)?
    class_name: Optional[str] = None  # Class name if method
    is_static: bool = False           # Is this a static method?
    modifiers: List[str] = field(default_factory=list)   # as written: public, static, async...
    is_extension: bool = False        # C# extension method: `x.M()` passes x as the first argument
    is_constructor: bool = False      # Is this a constructor?

    # Nested functions: the enclosing function's variables this body reads
    # (`captures`), the procedure it is defined in (`parent`), and the source
    # byte range used to find that parent. Set by the JS frontend; the
    # translator hands the enclosing procedure's taint to the captured names.
    captures: List[str] = field(default_factory=list)
    # Decorators / annotations / attributes on the procedure and on each
    # parameter (by name), with their arguments. See metadata.Annotation.
    annotations: List[Annotation] = field(default_factory=list)
    param_annotations: Dict[str, List[Annotation]] = field(default_factory=dict)
    # Declared type of each parameter as written (`Request`, `HttpServletRequest`),
    # for the languages whose syntax declares one.
    param_types: Dict[str, str] = field(default_factory=dict)
    # The type arguments of a parameter's declared type, as written (C#: `EntityTypeBuilder<Coupon>
    # builder` -> {"builder": ["Coupon"]}); param_types drops them.
    param_type_args: Dict[str, List[str]] = field(default_factory=dict)
    # TypeScript: the type a local is declared or cast with (`const m: EntityManager = ...`, `const
    # m = ctx.manager as SqlEntityManager`), without type arguments; a local declared with two
    # different types is left out.
    local_types: Dict[str, str] = field(default_factory=dict)
    # Declared return type as written (TypeScript `): Repository<E>`, an async function's
    # `Promise<T>` read as T), without type arguments; "" when none is declared.
    return_type: str = ""
    # A destructuring parameter (`({ body, query: q }) => ...`) is one positional parameter named
    # `$argN`, its names bound at entry from it; this maps `$argN` to the pattern as written.
    param_patterns: Dict[str, str] = field(default_factory=dict)
    variadic: Set[str] = field(default_factory=set)   # Python: the *args / **kwargs parameters
    # Declared class of the variables, parameters and fields this procedure's calls use as
    # receivers (`_repo` -> "UserRepository"), as the frontend can read them; lets a call
    # `_repo.Find(x)` resolve to the method of a class the program defines.
    var_types: Dict[str, str] = field(default_factory=dict)
    # C/C++: the declared type of each local and parameter declared as a plain variable (no
    # pointer or array declarator), as written (`unsigned`, `int64_t`); "" where a name is
    # declared twice with different types. Read by the integer-range checks (CWE-190/191).
    scalar_types: Dict[str, str] = field(default_factory=dict)
    # C/C++: the element type of each local declared as a one-level pointer (`char *p` -> "char")
    # or a one-dimensional array (`int buf[10]` -> "int"); "" where it is anything else or a name is
    # declared twice differently. Pointer arithmetic is in these units, so a pointer is followed to
    # the array or block it points into only when every hop has the same element type.
    element_types: Dict[str, str] = field(default_factory=dict)
    # Callees this function is passed to as an argument (`app.get('/x', handler)`
    # -> ["app.get"]), by their textual names; set by the JS frontend.
    registered_via: List[str] = field(default_factory=list)
    # What the module exports this procedure as (`default`, `search`): read by entry points that
    # follow a framework's file-system convention (Next.js pages/api, Sails controllers).
    exported_as: List[str] = field(default_factory=list)
    # Directives at the top of its body (`"use server"`); a module's are `Program.directives`.
    directives: List[str] = field(default_factory=list)
    # The same, with the argument position: ("withName", 1) for `withName(req, (name) => ...)`.
    # Lets a call to a callback PARAMETER inside `withName` resolve to the function passed in.
    passed_as: List[Tuple[str, int]] = field(default_factory=list)
    # JS: what the fields of a returned object literal are (`return { db: pool }`: db -> "pool"),
    # for values a framework passes on (registrations.context_links); a field written another way
    # is absent, and one returned differently on two paths is dropped.
    returned_fields: Dict[str, str] = field(default_factory=dict)
    # C#: member chains the frontend resolved by type to a source (`Request.Query` in a controller,
    # `uploadFile.PostedFile.FileName`): chain -> source kind, for inline reads in expressions.
    member_sources: Dict[str, str] = field(default_factory=dict)
    # Pack entry points this procedure is (`"mcp-servers:tool"`), set by packs.apply.
    entry_kinds: List[str] = field(default_factory=list)
    # Python: the body has an `assert` statement of its own (pytest's tests; frame/sil/test_code.py).
    asserts: bool = False
    # JS/TS: the function returns markup (a JSX element or fragment): it renders a view.
    renders: bool = False
    parent: Optional[str] = None
    span: Optional[Tuple[int, int]] = None
    # The definition's last source line (1-based); `span` is in BYTES. 0 when not recorded.
    end_line: int = 0

    # Does the body contain a try/catch? The frontends translate handler bodies
    # inline instead of giving them their own edges, so for a procedure with one
    # the CFG understates the ways control can leave. Any analysis that concludes
    # something from the ABSENCE of an exit path must abstain when this is set.
    has_exception_handler: bool = False

    # Locals declared as a fixed-size array, mapped to their element count, for
    # example `char buf[10]` -> {"buf": 10}. The IR lowers such a declaration to
    # `buf = null` and keeps no type, so the bound is a syntactic fact only the
    # frontend can see, in the same way `loop_body_can_exit` is. A name declared
    # more than once with different bounds is omitted rather than guessed at.
    fixed_array_bounds: Dict[str, int] = field(default_factory=dict)

    # Locals in `fixed_array_bounds` whose element type is a one-byte character
    # type (`char`, `unsigned char`, `signed char`, `uint8_t`, ...), so the
    # element count is also the capacity in bytes. Absent for every other
    # element type: byte-level copy checks only reason about these.
    char_array_locals: Set[str] = field(default_factory=set)

    # Every local declared with array syntax, whatever its size expression
    # (`char b[64]`, `char b[SOME_MACRO]`, `int m[N][M]`). `fixed_array_bounds`
    # only holds literal sizes, but a macro-sized array is still an array: its
    # name denotes storage, never an uninitialized scalar.
    array_locals: Set[str] = field(default_factory=set)

    # Locals declared with the `static` storage-class specifier (`static json_t x`).
    # They have static storage duration, not automatic: the address of one does not
    # dangle when the function returns, so `return &x` is not a return of a stack
    # address (CWE-562) and freeing one is not a non-heap free.
    static_locals: Set[str] = field(default_factory=set)

    # The function's source did not parse cleanly (typically unexpanded statement
    # macros such as `Py_BEGIN_ALLOW_THREADS` with no semicolon). tree-sitter
    # error-recovers, so the CFG can drop whole statements and loops; dataflow
    # facts derived from it (null-ness, definedness, freed state) are unreliable.
    has_parse_errors: bool = False

    # Procedures sharing one name (overloads; see Program.add_procedure): the
    # group's (parameter count, has varargs) and this one's position in it.
    # Members after the first are named `name#2`, `name#3`, ...; empty when
    # the name is unique.
    overload_arities: List[Tuple[int, bool]] = field(default_factory=list)
    overload_index: int = 0
    has_varargs: bool = False         # last parameter takes any number of args
    # Declared parameter types where the frontend knows them (Java), else
    # None per parameter; lets a call whose argument types differ be told
    # apart from a same-arity overload (e.g. one inherited from a superclass).
    param_type_names: List[Optional[str]] = field(default_factory=list)
    ret_type_name: Optional[str] = None
    # Does the enclosing class declare supertypes (extends / implements)? Then
    # an inherited overload, invisible in this file, may take a call.
    class_open: bool = True

    @property
    def simple_name(self) -> str:
        """The method/function name as called: `f` for `A.f` and `A.f#2`, and for a C++
        method `ns::A::f`."""
        name = self.name.rsplit(".", 1)[-1].split("#", 1)[0]
        return name.rsplit("::", 1)[-1] if self.is_method else name

    def accepts_arity(self, n_args: int) -> bool:
        """Can a call with `n_args` arguments resolve to this overload? With no
        overload information, any call by this name can."""
        if not self.overload_arities:
            return True
        accepting = [i for i, (n, varargs) in enumerate(self.overload_arities)
                     if n_args == n or (varargs and n_args >= n - 1)]
        return accepting == [self.overload_index]

    # Internal state for building CFG
    _next_node_id: int = field(default=0, repr=False)

    def __str__(self) -> str:
        params_str = ", ".join(f"{p.name}: {t}" for p, t in self.params)
        ret_str = f" -> {self.ret_type}" if self.ret_type else ""
        return f"def {self.name}({params_str}){ret_str}"

    # =========================================================================
    # CFG Construction
    # =========================================================================

    def new_node(self, kind: NodeKind = NodeKind.NORMAL) -> Node:
        """Create a new CFG node"""
        node = Node(id=self._next_node_id, kind=kind)
        self._next_node_id += 1
        return node

    def add_node(self, node: Node) -> None:
        """Add a node to the CFG"""
        self.nodes[node.id] = node

    def connect(self, from_id: int, to_id: int) -> None:
        """Connect two nodes with an edge"""
        if from_id in self.nodes and to_id in self.nodes:
            self.nodes[from_id].add_succ(to_id)
            self.nodes[to_id].add_pred(from_id)

    def get_node(self, node_id: int) -> Optional[Node]:
        """Get a node by ID"""
        return self.nodes.get(node_id)

    # =========================================================================
    # CFG Traversal
    # =========================================================================

    def cfg_iter(self) -> Iterator[Node]:
        """Iterate over nodes in CFG order (BFS from entry)"""
        if self.entry_node not in self.nodes:
            return

        visited = set()
        queue = [self.entry_node]

        while queue:
            node_id = queue.pop(0)
            if node_id in visited or node_id not in self.nodes:
                continue

            visited.add(node_id)
            yield self.nodes[node_id]

            queue.extend(self.nodes[node_id].succs)

    def reverse_postorder(self) -> List[Node]:
        """Get nodes in reverse postorder (useful for dataflow)"""
        visited = set()
        postorder = []

        def dfs(node_id: int):
            if node_id in visited or node_id not in self.nodes:
                return
            visited.add(node_id)
            for succ_id in self.nodes[node_id].succs:
                dfs(succ_id)
            postorder.append(self.nodes[node_id])

        dfs(self.entry_node)
        return list(reversed(postorder))

    def get_all_instrs(self) -> Iterator[Instr]:
        """Iterate over all instructions in the procedure"""
        for node in self.cfg_iter():
            yield from node.instrs

    # =========================================================================
    # Analysis helpers
    # =========================================================================

    def get_param_names(self) -> List[str]:
        """Get list of parameter names"""
        return [p.name for p, _ in self.params]

    def get_local_names(self) -> List[str]:
        """Get list of local variable names"""
        return list(self.locals.keys())

    def get_all_vars(self) -> Set[str]:
        """Get all variable names (params + locals)"""
        result = set(self.get_param_names())
        result.update(self.get_local_names())
        return result


# =============================================================================
# Program
# =============================================================================

@dataclass
class Program:
    """
    A complete SIL program.

    Contains:
    - All procedures
    - Global variables
    - Library specifications (for known APIs)
    """

    # All procedures indexed by name
    procedures: Dict[str, Procedure] = field(default_factory=dict)

    # Global variables
    globals: Dict[str, Typ] = field(default_factory=dict)

    # Library specifications for external functions
    library_specs: Dict[str, ProcSpec] = field(default_factory=dict)

    # Source file information
    source_files: List[str] = field(default_factory=list)

    # Source language, set by the frontend. Needed where two languages give the
    # same SIL shape different meanings: an unqualified call to the enclosing
    # method's own name is recursion in Java and C#, which resolve it through the
    # implicit receiver, but names an unrelated free function in Python and
    # JavaScript, which require `self.` / `this.` for a method call.
    language: str = ""

    # C/C++: names of function-like macros defined in the translation unit. A
    # call to one may write its bare-variable arguments (see the translator's
    # `_arg_may_define`).
    function_macros: Set[str] = field(default_factory=set)
    # C/C++: object-like macros that are one string literal (`#define ALLOWED "https://..."`).
    string_macros: Dict[str, str] = field(default_factory=dict)
    # ... and the line each is defined on (where a hardcoded credential macro is reported).
    string_macro_lines: Dict[str, int] = field(default_factory=dict)
    # C/C++: file-scope arrays with a known element count (`static int per_op[NUM_OPS];`);
    # -1 marks a name declared twice with different bounds.
    global_array_bounds: Dict[str, int] = field(default_factory=dict)
    # C/C++: integer typedefs resolved to a width the integer model knows
    # (`png_uint_32` -> `unsigned int`), collected from this file and, in a directory scan, the
    # project's headers. The range checks read a variable's width through this so a library
    # typedef is modelled, not skipped. See frame/sil/c_type_table.py.
    int_typedefs: Dict[str, str] = field(default_factory=dict)
    # C/C++: struct / union field types (struct name -> {field: type text}), for field
    # definedness and region reasoning.
    struct_fields: Dict[str, Dict[str, str]] = field(default_factory=dict)
    # C/C++: a typedef name -> the struct_fields key its fields live under (`png_row_infop` ->
    # `png_row_info`), including pointer typedefs, so a variable's field type can be resolved.
    struct_aliases: Dict[str, str] = field(default_factory=dict)
    # C/C++: project-wide exported-function index (symbol -> the single file key that defines it
    # non-static), from the scanner's `_project_c_symbols` pre-pass (see c_type_table.
    # exported_symbols). The cross-file C IPA (A3) resolves a call to a function not defined in
    # the current file through this, and never guesses: a static or multiply-defined symbol is
    # absent. Behaviour-neutral until a consumer reads it.
    exported_symbols: Dict[str, str] = field(default_factory=dict)

    # Language-specific map from a receiver's declared type to the receiver
    # names its specs are keyed under (Java: java_specs.type_spec_receivers);
    # used by spec_for_call when a Call carries `receiver_type`.
    type_spec_receivers: Optional[Callable[[str], tuple]] = None

    # Declared supertypes of each class in the program (Java), for overload
    # resolution's subtype test.
    class_supertypes: Dict[str, List[str]] = field(default_factory=dict)

    # Class-like declarations: bases/interfaces (as written and resolved) and
    # annotations, and the file's local-name -> qualified-name import table.
    class_info: Dict[str, ClassInfo] = field(default_factory=dict)
    imports: Dict[str, str] = field(default_factory=dict)
    import_wildcards: List[str] = field(default_factory=list)   # on-demand imports / usings / includes
    # Compiled-regex constants of the file (name -> pattern text), for judging guards such
    # as `HOST.fullmatch(x)`; see frame/sil/source_facts.py.
    constant_regexes: Dict[str, str] = field(default_factory=dict)
    # names bound once to a literal-only collection and never written into (source_facts):
    # a lookup in one yields one of its constants, whatever the key
    constant_tables: Set[str] = field(default_factory=set)
    module_string_lists: Dict[str, List[str]] = field(default_factory=dict)   # Python: `NAME = ["a.b", ...]`
    value_returns: Dict[str, str] = field(default_factory=dict)   # packs' [[returns]]: call id -> type
    # Names ("language/pack") of the framework packs applied to this program.
    packs_applied: List[str] = field(default_factory=list)
    # C/C++ library facts the applied packs state (`[[function]]`): name -> packs.schema.FunctionFact
    library_facts: Dict[str, Any] = field(default_factory=dict)
    # The packs (packs.schema.Pack) applied to this program, for the translator's pack kinds
    # (`[[middleware]]`, `[[request_attribute]]`).
    active_packs: List[Any] = field(default_factory=list)
    # Calls that pass a function to another (`app.get(path, handler)`), kept for the project step
    # that resolves receivers handed in as parameters and handlers defined in other files
    # (frame/sil/registrations.py).
    registrations: List[Any] = field(default_factory=list)
    # JavaScript `[[registration]]` values (frame/sil/registrations.py): parts of a registered value
    # another module exports (`ObjectRegistration`), the functions each server was handed (server
    # -> registered_as -> procedures), context functions (procedure, server, context_of, param), and
    # the functions each export of this module holds (export -> ("proc", proc, path) / module parts).
    object_registrations: List[Any] = field(default_factory=list)
    server_handlers: Dict[str, Dict[str, List[str]]] = field(default_factory=dict)
    context_links: List[Tuple[str, str, str, int]] = field(default_factory=list)
    object_exports: Dict[str, List[Any]] = field(default_factory=dict)
    # JavaScript: a call name that is one procedure of the file, other than by the procedure's
    # own name (`svc.run` with `const svc = { run(h) {...} }` bound once, a class's static method
    # `U.run`): call name -> procedure name.
    member_procedures: Dict[str, str] = field(default_factory=dict)
    # (context function, handler, parameter) within this file (registrations.context_links).
    context_handler_links: List[Tuple[str, str, int]] = field(default_factory=list)
    # The directive prologue of the module (`"use server"`, `"use strict"`), for JS/TS.
    directives: List[str] = field(default_factory=list)
    # Class (full name) -> its declared instance fields, for languages that write a
    # field by its bare name (Java, C#). Not `ClassInfo.fields`, which C# keeps for
    # model-bound members only.
    declared_fields: Dict[str, Set[str]] = field(default_factory=dict)
    # First line the parser could not read (None: the file parsed cleanly).
    syntax_error_line: Optional[int] = None

    def __str__(self) -> str:
        lines = [f"Program with {len(self.procedures)} procedures:"]
        for name in self.procedures:
            lines.append(f"  - {name}")
        return "\n".join(lines)

    # =========================================================================
    # Procedure management
    # =========================================================================

    # -- Java overload resolution (JLS 15.12, approximated soundly) ------------

    _WIDENING = {
        "byte": {"short", "int", "long", "float", "double"},
        "short": {"int", "long", "float", "double"},
        "char": {"int", "long", "float", "double"},
        "int": {"long", "float", "double"},
        "long": {"float", "double"},
        "float": {"double"},
        "double": set(), "boolean": set(),
    }
    _BOX = {"int": "Integer", "long": "Long", "short": "Short", "byte": "Byte",
            "char": "Character", "float": "Float", "double": "Double", "boolean": "Boolean"}
    # Every supertype of these final JDK types: nothing else accepts them.
    _NUMBER_SUPERS = frozenset({"Object", "Number", "Comparable", "Serializable",
                                "Constable", "ConstantDesc"})
    _FINAL_SUPERTYPES = dict.fromkeys(("Integer", "Long", "Short", "Byte", "Float", "Double"),
                                      _NUMBER_SUPERS)
    _FINAL_SUPERTYPES.update({
        "String": frozenset({"Object", "CharSequence", "Comparable", "Serializable",
                             "Constable", "ConstantDesc"}),
        "Boolean": frozenset({"Object", "Comparable", "Serializable", "Constable"}),
        "Character": frozenset({"Object", "Comparable", "Serializable", "Constable"}),
    })

    def _supertypes(self, cls: str) -> Optional[set]:
        """All supertypes of an in-file class, or None when its hierarchy
        leaves the file (an unknown superclass could be anything)."""
        if cls not in self.class_supertypes:
            return None
        seen, todo, known = set(), [cls], True
        while todo:
            c = todo.pop()
            if c in seen:
                continue
            seen.add(c)
            if c not in self.class_supertypes:
                if c != cls:
                    known = False
                continue
            todo.extend(self.class_supertypes[c])
        seen.discard(cls)
        return (seen | {"Object"}) if known else None

    def java_convertible(self, arg: Optional[str], param: Optional[str]) -> str:
        """Can an argument of static type `arg` be passed for `param`?
        "yes", "no", or "maybe" when the types do not settle it."""
        if arg is None or param is None:
            return "maybe"
        if arg == param:
            return "yes"
        prim = self._WIDENING
        if arg == "null":
            return "no" if param in prim else "yes"
        if param == "Object":
            return "yes"
        if arg in prim:
            if param in prim:
                return "yes" if param in prim[arg] else "no"
            if param == self._BOX[arg] or param in ("Number", "Comparable", "Serializable") \
                    and arg != "boolean":
                return "yes"
            return "no"
        if param in prim:
            unboxed = {v: k for k, v in self._BOX.items()}.get(arg)
            if unboxed is None:
                return "no"
            return "yes" if unboxed == param or param in prim[unboxed] else "no"
        if arg.endswith("[]") or param.endswith("[]"):
            if arg.endswith("[]") and param.endswith("[]"):
                a_elem, p_elem = arg[:-2], param[:-2]
                if a_elem in prim or p_elem in prim:   # no widening of primitive arrays
                    return "yes" if a_elem == p_elem else "no"
                return self.java_convertible(a_elem, p_elem)
            if arg.endswith("[]"):
                return "yes" if param in ("Cloneable", "Serializable") else "no"
            return "no"
        if arg in self._FINAL_SUPERTYPES:
            return "yes" if param in self._FINAL_SUPERTYPES[arg] else "no"
        supers = self._supertypes(arg)
        if supers is not None:
            return "yes" if param in supers else "no"
        return "maybe"

    def resolve_java_call(self, class_name: str, method: str,
                          arg_types: List[Optional[str]],
                          assume_closed: bool = False) -> Optional[Procedure]:
        """The procedure an unqualified call `method(args)` inside
        `class_name` invokes, or None when the file cannot settle it.

        Candidates are the class's methods of that name whose arity fits and
        none of whose parameters provably rejects its argument. The call
        resolves only to a single remaining candidate, and only if no hidden
        overload could win: every argument matches its parameter exactly (no
        inherited method is more specific than an exact match), or the class
        has no supertypes at all."""
        n = len(arg_types)
        cands = []
        for p in self.procedures.values():
            if (p.class_name or "").rsplit(".", 1)[-1] != class_name.rsplit(".", 1)[-1] \
                    or p.simple_name != method:
                continue
            params = p.param_type_names or [None] * len(p.params)
            if not (n == len(params) or (p.has_varargs and n >= len(params) - 1)):
                continue
            verdicts = []
            for i, a in enumerate(arg_types):
                if p.has_varargs and i >= len(params) - 1:
                    last = params[-1]
                    if n == len(params) and self.java_convertible(a, last) == "yes":
                        verdicts.append("yes")
                        continue
                    t = last[:-2] if last and last.endswith("[]") else None
                else:
                    t = params[i]
                verdicts.append(self.java_convertible(a, t))
            if "no" not in verdicts:
                cands.append((p, verdicts, params))
        def exact(params):
            return len(arg_types) == len(params) and all(
                a is not None and a == t for a, t in zip(arg_types, params))

        # An exact match is the most specific applicable method: any other
        # applicable overload (here or inherited) takes supertypes of these
        # argument types, so Java picks the exact one.
        exact_cands = [p for p, _, params in cands if exact(params)]
        if len(exact_cands) == 1:
            return exact_cands[0]
        if len(cands) != 1:
            return None
        p, verdicts, params = cands[0]
        # Only one candidate here: it is the method called unless a supertype
        # of the class could contribute an overload this file does not show.
        # (A project that has seen the supertypes passes assume_closed.)
        return None if (p.class_open and not assume_closed) else p

    def add_procedure(self, proc: Procedure) -> None:
        """Add a procedure to the program.

        A second procedure with a name already present -- a Java/C#/C++
        overload, a Python property setter, the other arm of a C `#ifdef` -- is
        kept as `name#2`, `name#3`, ... rather than replacing the first, whose
        body would otherwise never be analysed. Every member of such a group
        records the group's arities so calls resolve to the right one
        (Procedure.accepts_arity)."""
        if self.procedures.get(proc.name) is proc:
            return
        base = proc.name
        if base in self.procedures:
            group = [p for p in self.procedures.values()
                     if p.name == base or p.name.startswith(base + "#")]
            proc.name = f"{base}#{len(group) + 1}"
            group.append(proc)
            arities = [(len(p.params), p.has_varargs) for p in group]
            for i, p in enumerate(group):
                p.overload_arities = list(arities)
                p.overload_index = i
        self.procedures[proc.name] = proc

    def get_procedure(self, name: str) -> Optional[Procedure]:
        """Get a procedure by name"""
        return self.procedures.get(name)

    def has_procedure(self, name: str) -> bool:
        """Check if procedure exists"""
        return name in self.procedures

    # =========================================================================
    # Specification lookup
    # =========================================================================

    def spec_for_call(self, call) -> Optional[ProcSpec]:
        """Spec for a Call instruction: by the receiver's declared type first
        (`DocumentBuilder b; b.parse` -> `documentBuilder.parse`), then by name."""
        pack_spec = getattr(call, "pack_spec", None)
        if pack_spec is not None:
            return pack_spec
        return self._spec_for_call(call)

    def _spec_for_call(self, call) -> Optional[ProcSpec]:
        func_name = call.get_full_name()
        recv_type = getattr(call, "receiver_type", None)
        if recv_type:
            # A method defined in this program (`m(x)` inside the class that
            # declares m, or a call on a variable of a class in this file) is
            # that procedure, not a same-named library API: no library spec, so
            # the translator's default handling of program calls applies
            # (argument taint flows to the result). Returning the procedure's
            # own empty ProcSpec would switch that propagation off.
            method = func_name.rsplit('.', 1)[-1]
            for proc in self.procedures.values():
                if proc.class_name == recv_type and proc.simple_name == method:
                    return None
        if recv_type and self.type_spec_receivers and '.' in func_name:
            return typed_spec_lookup(
                self.library_specs, recv_type, func_name,
                getattr(call, "receiver_exact", False),
                lambda: self.get_spec(func_name), self.type_spec_receivers)
        # A call on a value a library call produced (`cur = conn.cursor(); cur.execute(q)`):
        # looked up under the value's type (specs/data/value-types.toml), and never under a
        # guessed receiver name, since what the receiver is is known.
        canonical = getattr(call, "canonical", None)
        if canonical and (self.language or "") in ("javascript", "typescript") \
                and canonical in self.library_specs and canonical != func_name:
            return self.library_specs[canonical]   # a module's value bound in a function (`node-serialize.unserialize`)
        if canonical and (self.language or "") == "cpp" and '.' in func_name and "::" in canonical:
            # C++: `xs.push_back(q)` on a declared `std::vector<...> xs` has the id
            # `std::vector::push_back` (the frontend's typed member calls); its row is keyed
            # `vector::push_back` like the C++ tables' other members
            for key in (canonical, canonical[5:] if canonical.startswith("std::") else None):
                if key and key in self.library_specs:
                    return self.library_specs[key]
        if canonical and '.' in func_name:
            from .value_origins import typed_names
            for key in typed_names(canonical, self.language, getattr(self, "value_returns", None)):
                spec = self.library_specs.get(key)
                if spec is not None:
                    return spec
            return self.get_spec(func_name, guess=False)
        return self.get_spec(func_name)

    def get_spec(self, func_name: str, guess: bool = True) -> Optional[ProcSpec]:
        """
        Get specification for a function.

        Looks up in order:
        1. User-defined procedure specs
        2. Library specs (exact match)
        3. Library specs (method name match for var.method patterns)
        """
        return self._get_spec(func_name, guess)

    def _get_spec(self, func_name: str, guess: bool = True) -> Optional[ProcSpec]:
        # Check user procedures first -- but a pack or library rule that names this call a source,
        # sink or sanitizer wins over the procedure's own (empty) spec, so a pack can tag a
        # project's own helper (render/query/clean) and have it apply to the same-file definition.
        if func_name in self.procedures:
            own = self.procedures[func_name].spec
            lib = self.library_specs.get(func_name)
            if lib is not None and (lib.is_taint_source() or lib.is_taint_sink() or lib.is_taint_sanitizer()) \
                    and not (own.is_taint_source() or own.is_taint_sink() or own.is_taint_sanitizer()):
                return lib
            return own
        if (self.language or "") == "python" and "." in func_name:
            # Python: a row under a type's receiver name (`cursor.execute`) is that type's, found
            # through the value's type (spec_for_call); a variable of the same name is not one.
            # Nor does a written name match a row by its trailing part or its method name alone.
            from .value_origins import stand_ins
            if func_name.split(".", 1)[0] in stand_ins("python") and func_name.split(".", 1)[0] not in self.imports:
                return None
            spec = self.library_specs.get(func_name)
            if spec is None and guess:
                from frame.sil.specs.receiver_guesses import guesses
                method = func_name.rsplit(".", 1)[-1]
                for prefix in guesses(self.language):
                    g = self.library_specs.get(f"{prefix}.{method}")
                    if g and not (g.exact_class or g.is_sink or g.is_source or g.is_sanitizer):
                        return g
            return spec

        from .value_origins import by_name
        language = self.language or ""
        if language == "java":
            # Java: a written name finds a source or sink only when it names a class (or a plain
            # function); a variable's name or a trailing method name finds at most a propagator or
            # sanitizer (sources and sinks are reached through the receiver's declared type).
            from .frontends.java_frontend import _names_a_class, _source_or_sink, _without_package
            spec = self.library_specs.get(func_name) or self.library_specs.get(_without_package(func_name))
            if spec is not None and (_names_a_class(func_name) or not _source_or_sink(spec)):
                return spec
            if func_name.startswith(('super().', 'super.')) or '.' not in func_name:
                return None
            parts = func_name.split('.')
            for i in range(1, len(parts)):
                spec = self.library_specs.get('.'.join(parts[i:]))
                if spec is not None and not _source_or_sink(spec):
                    return spec
            if guess and not parts[-2][:1].isupper():   # a guessed receiver: a propagation row only
                from frame.sil.specs.receiver_guesses import guesses
                for prefix in guesses(language):
                    g = self.library_specs.get(f"{prefix}.{parts[-1]}")
                    if g and not (g.exact_class or _source_or_sink(g) or g.is_sanitizer):
                        return g
            return None
        if language == "csharp":
            # C#: the frontend resolves sources and sinks by declared type, inherited member and
            # extension method; a written name here finds one only when its head is not a local
            # (`File.ReadAllText`, `Request.Query`), and a trailing part or method name at most a
            # propagator or sanitizer.
            from .metadata import csharp_without_namespace
            spec = self.library_specs.get(func_name) or self.library_specs.get(csharp_without_namespace(func_name))
            head = func_name.split(".", 1)[0]
            if spec is not None and ("." not in func_name or head[:1].isupper()
                                     or not (spec.is_source or spec.is_sink or spec.is_sanitizer)):
                return spec
            parts = func_name.split('.')
            for i in range(1, len(parts)):
                spec = self.library_specs.get('.'.join(parts[i:]))
                # sources are member chains the frontend typed (Procedure.member_sources)
                if spec is not None and not (spec.is_sink or spec.is_sanitizer or spec.is_source):
                    return spec
            if guess and len(parts) > 1:
                from frame.sil.specs.receiver_guesses import guesses
                for prefix in guesses(language):
                    g = self.library_specs.get(f"{prefix}.{parts[-1]}")
                    if g and not (g.exact_class or g.is_source or g.is_sink or g.is_sanitizer):
                        return g
            return None
        # Check library specs (exact match)
        spec = self.library_specs.get(func_name) if by_name(func_name, language) else None
        if spec:
            return spec

        # For method calls like "var.method", try matching just the method name
        # This handles cases like "__nested_4.decode" matching "str.decode" or "bytes.decode"
        if func_name.startswith(('super().', 'super.')):
            return None           # a base-class method of the project, not a library call of that name
        if '.' in func_name:
            # First try suffix match for chained patterns like getWriter().format
            # This gives priority to more specific patterns like getWriter().format over String.format
            parts = func_name.split('.')
            for i in range(1, len(parts)):
                suffix = '.'.join(parts[i:])
                if language in ("javascript", "typescript") and '.' in suffix and not _js_suffix_head(suffix):
                    continue                     # a module's row is not a member of something else
                spec = self.library_specs.get(suffix) if by_name(suffix, language) else None
                if spec:
                    if spec.global_only and '.'.join(parts[:i]) not in GLOBAL_OBJECTS:
                        return None
                    if language in ("javascript", "typescript") and '.' not in suffix \
                            and (spec.is_sink or spec.is_source) and '.'.join(parts[:i]) not in GLOBAL_OBJECTS:
                        return None      # a global / module function, as a method only of the global object
                    return spec

            method_name = parts[-1]
            # A capitalised receiver names a class or a module constant
            # (`GSSManager.getInstance`, `SUBPROCESS_OPTIONS.get`), whose type
            # is not ours to guess: guessing made every `Calendar.getInstance()`
            # a MessageDigest.getInstance and every WeakMap lookup a request.get.
            receiver = '.'.join(parts[:-1])
            if receiver.rsplit('.', 1)[-1][:1].isupper():
                return None
            # Conventional receiver names of this language (specs/data/receiver-guesses.toml)
            from frame.sil.specs.receiver_guesses import guesses
            for prefix in (guesses(self.language) if guess else ()):
                qualified_name = f"{prefix}.{method_name}"
                spec = self.library_specs.get(qualified_name)
                # A guessed type only ever says how taint moves through the call: a source, sink
                # or sanitizer needs evidence of what the receiver is.
                if spec and not (spec.exact_class or spec.is_sink or spec.is_source or spec.is_sanitizer):
                    return spec
            # Also try bare method name (e.g., "xpath" for "root.xpath")
            spec = self.library_specs.get(method_name)
            if spec and not spec.global_only:
                return spec

        return None

    def add_library_spec(self, func_name: str, spec: ProcSpec) -> None:
        """Add a library specification"""
        self.library_specs[func_name] = spec

    def is_source(self, func_name: str) -> bool:
        """Check if function is a taint source"""
        spec = self.get_spec(func_name)
        return spec.is_taint_source() if spec else False

    def is_sink(self, func_name: str) -> bool:
        """Check if function is a taint sink"""
        spec = self.get_spec(func_name)
        return spec.is_taint_sink() if spec else False

    def is_sanitizer(self, func_name: str) -> bool:
        """Check if function is a sanitizer"""
        spec = self.get_spec(func_name)
        return spec.is_taint_sanitizer() if spec else False

    # =========================================================================
    # Analysis
    # =========================================================================

    def get_call_graph(self) -> Dict[str, Set[str]]:
        """
        Build the call graph.

        Returns a dict mapping procedure name to set of called procedure names.
        """
        from .instructions import Call

        call_graph = {}

        for proc_name, proc in self.procedures.items():
            callees = set()

            for instr in proc.get_all_instrs():
                if isinstance(instr, Call):
                    callee = instr.get_func_name()
                    callees.add(callee)

            call_graph[proc_name] = callees

        return call_graph

    def get_entry_points(self) -> List[str]:
        """
        Get likely entry point procedures.

        Heuristics:
        - Functions named 'main'
        - Functions not called by anyone else
        - HTTP handlers (for web frameworks)
        """
        call_graph = self.get_call_graph()

        # Find all callees
        all_callees = set()
        for callees in call_graph.values():
            all_callees.update(callees)

        # Entry points are procedures not called by others
        entry_points = []
        for proc_name in self.procedures:
            if proc_name not in all_callees:
                entry_points.append(proc_name)

            # Also include 'main' even if called
            if proc_name in ('main', '__main__'):
                if proc_name not in entry_points:
                    entry_points.append(proc_name)

        return entry_points

    def iter_all_instrs(self) -> Iterator[Tuple[str, Node, Instr]]:
        """Iterate over all instructions in all procedures"""
        for proc_name, proc in self.procedures.items():
            for node in proc.cfg_iter():
                for instr in node.instrs:
                    yield proc_name, node, instr
