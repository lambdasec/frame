"""Framework pack schema: what a pack file may say, and strict validation.

A pack is a TOML file describing one framework or library for one language:

    [pack]
    name = "fastapi"
    language = "python"                 # python javascript typescript java csharp c cpp
    description = "FastAPI / Starlette handlers"
    detect = { imports = ["fastapi", "starlette"] }

    [[entrypoint]]                       # who receives attacker data
    decorator = ["*.get", "*.post"]
    params = "all"
    exclude_param_type = ["fastapi.Request"]

    [[source]]   call = [...]  kind = "user_input"
    [[sink]]     call = [...]  args = [0]  kind = "sql"
    [[sanitizer]] call = [...] kinds = ["xss"]
    [[propagator]] call = [...] from = [0] to = "return"

`call` patterns are canonical callee ids (`flask.request.args.get`; `*` matches
within a dotted name). `name` patterns are textual call names (`res.send`, matched
as a whole name or a dotted suffix) and are the fallback for receivers whose type
the frontend cannot know; they apply only when the pack's `detect` evidence holds.

A pack REFINES the built-in specs: the fields it sets override the built-in spec
of the same call, everything else is kept.
"""

from __future__ import annotations

import re

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ..instructions import SinkKind, TaintKind, _SINK_KIND_ALIASES

CODE_LANGUAGES = ("python", "javascript", "typescript", "java", "csharp", "c", "cpp")
# Infrastructure formats: their packs hold only [[policy]] entries (frame/iac).
IAC_LANGUAGES = ("kubernetes", "terraform", "cloudformation", "dockerfile")
LANGUAGES = CODE_LANGUAGES + IAC_LANGUAGES

_SOURCE_KINDS = {k.value for k in TaintKind} | {"user_input", "network_input", "file_input"}
_SINK_KINDS = {k.value for k in SinkKind} | set(_SINK_KIND_ALIASES)

_PACK_KEYS = {"name", "language", "description", "detect", "version", "references", "dict_queries", "globals",
              "response_body_calls"}
_DETECT_KEYS = {"imports", "annotations", "extends", "files", "module_names", "dependencies"}
_ENTRY_KEYS = {"id", "decorator", "annotation", "class_decorator", "class_annotation", "extends",
               "method", "registered_via", "event", "class_name", "modifiers", "exclude_modifiers", "exclude_decorator", "exclude_method", "param_positions", "params_from", "first_param", "params", "param_annotation", "param_type", "exclude_param",
               "exclude_param_type", "tainted_param_type", "fields", "field_annotation", "kind", "description",
               "request_type", "arity", "exclude_arity", "module_path", "exports", "directives", "body_directives", "origin",
               "receiver", "unbound", "route_syntax", "route_args", "exclude_services", "exclude_param_annotation"}
_REQUEST_TYPE_KEYS = {"id", "fields", "methods", "server_state", "kinds", "objects", "headers", "sessions",
                      "identities", "proxies", "origin", "description", "references"}
_SOURCE_KEYS = {"call", "name", "kind", "out_args", "description"}
_SINK_KEYS = {"call", "name", "args", "arg_names", "kind", "when_kwarg", "json_for_literals", "renders_view",
              "property", "description", "kind_by_key"}
_SANITIZER_KEYS = {"call", "name", "kinds", "description"}
_PROPAGATOR_KEYS = {"call", "name", "from", "to", "receiver", "description"}
_SETTING_KEYS = {"id", "kind", "keys", "value", "values", "at", "call", "receiver", "description"}
_FUNCTION_KEYS = {"name", "allocates", "frees", "frees_arg", "allocates_via", "noreturn", "may_longjmp",
                  "dereferences", "writes_headers", "description"}
_LAMBDA_KEYS = {"id", "methods", "qualified", "imports", "param_types", "description"}
_POLICY_KEYS = {"id", "title", "severity", "cwe", "when", "resources", "overrides", "tags", "references",
                "description"}
_DEFINE_KEYS = {"name", "params", "body", "description"}
_JAVA_KIND_KEYS = {
    "annotated_query": {"id", "annotations", "substitution", "kind", "param_name_annotation", "lone_parameter",
                        "description"},
    "required_flag": {"id", "types", "escape", "setter", "value", "kind", "description"},
    "disabled_protection": {"id", "configurer", "disable", "kind", "description"},
    "handler_return": {"id", "kind", "prefix", "class_decorator", "exclude_decorator", "return_type", "description"},
    "injected_field": {"id", "annotations", "description"},
}
_DEFERRED_KEYS = {"id", "methods", "description"}
_REGISTRATION_KEYS = {"id", "call", "arg", "option", "depth", "leaf_keys", "registered_as", "server_arg", "context_of",
                      "context_param", "description", "references"}
_FLUENT_KEYS = {"id", "methods", "roots", "name", "content_type", "content_type_header", "description"}
_TOOL_KEYS = {
    "python": {"id", "entrypoint", "decorator", "call", "name_kwarg", "text_kwargs", "when_kwargs", "docstring",
               "signature", "description"},
    "javascript": {"id", "entrypoint", "method", "name_arg", "description_arg", "config_arg", "name_field",
                   "text_fields", "handler_arg", "handler_field", "description"},
}
_TOP_KEYS = {"pack", "wrapper", "auth_gate", "identity", "operation_dispatch", "setting_registration", "returns", "entrypoint", "source", "sink", "sanitizer", "propagator", "setting", "function",
             "lambda_handler", "fluent", "registration", "deferred_call", "annotated_query",
             "required_flag", "disabled_protection", "handler_return", "injected_field", "same_origin_check", "service_registration",
             "request_attribute", "middleware", "returned_response", "option_call", "content_type_call", "tool_registration", "request_type", "callback_param",
             "policy", "define", "provided_action", "concurrency", "rate_limit", "invariant"}
POLICY_SEVERITIES = ("critical", "high", "medium", "low", "info")
# Route rule syntaxes whose variables an entry point can read (`route_syntax`): Werkzeug's
# `<converter(args):name>` (Flask, Quart): a rule must start with "/".
ROUTE_SYNTAXES = {"werkzeug": r"<(?:[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?:)?([A-Za-z_][A-Za-z0-9_]*)>"}
# What a [[setting]] reports, and where the setting can be written.
SETTING_KINDS = ("debug", "cookie_secure", "cookie_httponly")
SETTING_PLACES = ("kwarg", "assignment", "attribute", "subscript", "property", "member")


class PackError(ValueError):
    """A pack file that cannot be used; the message names the file and the field."""


@dataclass
class Entrypoint:
    id: str = ""
    decorator: List[str] = field(default_factory=list)          # decorators / annotations / attributes
    class_decorator: List[str] = field(default_factory=list)
    extends: List[str] = field(default_factory=list)
    method: List[str] = field(default_factory=list)
    registered_via: List[str] = field(default_factory=list)      # callee a handler is passed to
    event: List[str] = field(default_factory=list)               # with registered_via: the call's first literal
    class_name: List[str] = field(default_factory=list)          # globs on the class's own name (a convention)
    modifiers: List[str] = field(default_factory=list)           # all of these, as written (public)
    exclude_modifiers: List[str] = field(default_factory=list)   # none of these (static)
    exclude_decorator: List[str] = field(default_factory=list)   # none of these annotations ([NonAction])
    exclude_method: List[str] = field(default_factory=list)      # method-name globs that are not entries
    param_positions: List[int] = field(default_factory=list)     # only these parameters (0-based), if given
    params_from: int = 0                 # only parameters from this position on (0-based)
    first_param: List[str] = field(default_factory=list)         # globs on the first parameter (after self / cls)
    params: Any = "none"                 # "all" | "annotated" | "typed" | "none" | [names]
    param_annotation: List[str] = field(default_factory=list)
    param_type: List[str] = field(default_factory=list)
    exclude_param: List[str] = field(default_factory=list)
    exclude_param_type: List[str] = field(default_factory=list)
    exclude_param_annotation: List[str] = field(default_factory=list)   # not parameters with these ([FromServices])
    tainted_param_type: List[str] = field(default_factory=list)  # request objects: taint the whole param
    fields: str = ""                     # "" | "all" | "annotated" | "settable" (true means "all")
    field_annotation: List[str] = field(default_factory=list)
    kind: str = "user_input"
    request_type: str = ""               # the selected parameters are request objects of this [[request_type]]
    receiver: bool = False               # Python: select the method's bound receiver (`self`), not parameters
    unbound: bool = False                # Python: the framework calls methods unbound (positions count `self`)
    route_syntax: str = ""               # "werkzeug": only the parameters the route rule's `<converter:name>` names
    route_args: List[str] = field(default_factory=list)   # the decorator arguments holding the rule ("0", "rule")
    origin: str = ""                     # the selected parameters hold a value of this origin (`express.Response`)
    exclude_services: bool = False       # C#: not a parameter whose type the app registers as a DI service
    module_path: List[str] = field(default_factory=list)    # globs on the file's path (`**/pages/api/**`)
    exports: List[str] = field(default_factory=list)        # what the module exports it as (`default`, `*`)
    directives: List[str] = field(default_factory=list)     # a directive its module starts with (`use server`)
    body_directives: List[str] = field(default_factory=list)  # a directive its own body starts with
    arity: List[int] = field(default_factory=list)          # only functions with this many parameters
    exclude_arity: List[int] = field(default_factory=list)  # not functions with this many
    description: str = ""


@dataclass
class Rule:
    """One call-level rule; `role` is source | sink | sanitizer | propagator."""
    role: str
    call: List[str] = field(default_factory=list)
    name: List[str] = field(default_factory=list)
    kind: str = ""
    args: List[int] = field(default_factory=lambda: [0])
    arg_names: List[str] = field(default_factory=list)
    kinds: List[str] = field(default_factory=list)
    out_args: List[int] = field(default_factory=list)
    when_kwarg: Optional[Tuple[str, str]] = None
    propagate_from: List[int] = field(default_factory=list)
    propagate_to: str = "return"
    receiver: bool = False
    json_for_literals: bool = False      # sink: an object / array literal is sent as JSON, not as HTML
    # sink: request data written under one of these keys of an object argument is that kind
    # instead (`{ $where: "this.a == " + id }` runs as JavaScript: `eval`, CWE-94)
    kind_by_key: Dict[str, str] = field(default_factory=dict)
    renders_view: bool = False           # sink: (view, data) renders a template; only raw-printed data is a sink
    property: bool = False               # sink: assigning the property `call` names is the sink (`ctx.body = x`)
    description: str = ""
    # a sink only where nothing else already makes the call one (generated rules, frame/sca):
    # never replaces a built-in or pack sink kind
    only_if_not_sink: bool = False


@dataclass
class Setting:
    """A configuration value that switches a protection off (`category = "hardening"`):
    `keys` set to the literal `value` at one place. Only an explicit off switch is a finding;
    a missing option never is (defaults differ per library)."""
    id: str
    kind: str                            # one of SETTING_KINDS
    keys: List[str]
    value: bool
    at: str                              # one of SETTING_PLACES
    call: List[str] = field(default_factory=list)       # kwarg / property: the call it is passed to
    receiver: List[str] = field(default_factory=list)   # subscript / attribute / member: the object written
    values: List[str] = field(default_factory=list)     # member: other literal values that switch it off
    description: str = ""


@dataclass
class FunctionFact:
    """What a C or C++ function does with memory and control (`[[function]]`), as the c/cpp spec
    tables say it for the C library: a project's own allocator, `die()` or logging wrapper."""
    name: str
    allocates: str = ""                  # specs.tables.ALLOCATION_KINDS
    frees: str = ""                      # specs.tables.RELEASE_KINDS
    frees_arg: int = 0                   # the argument a deallocator releases (png_free(ctx, p): 1)
    allocates_via: Optional[int] = None
    noreturn: bool = False
    may_longjmp: bool = False            # may leave without returning (longjmp on failure)
    dereferences: List[int] = field(default_factory=list)   # -1: every argument
    writes_headers: bool = False         # writes an HTTP header from its literal argument (C)
    description: str = ""


@dataclass
class LambdaHandler:
    """Java: a lambda handed to one of the framework's registration methods (`get("/x", (req, res)
    -> ...)`) receives the framework's request objects, written without parameter types; these are
    its parameters' types, in order (`[[lambda_handler]]`)."""
    id: str
    methods: List[str]                   # the registration call's method (last part of its name)
    param_types: List[str]               # qualified types of the lambda's parameters, in order
    qualified: bool = False              # only `x.method(...)`, never a bare `method(...)`
    imports: List[str] = field(default_factory=list)   # the file must also import one of these
    description: str = ""


@dataclass
class Registration:
    """JavaScript: functions an application hands a framework inside a value it passes to one of
    the framework's calls (`[[registration]]`): `new ApolloServer({ resolvers })` registers the
    functions two object levels into its `resolvers` option (`Query.books`), each as
    `registered_as`, for an `[[entrypoint]] registered_via` to select. The value is followed
    through names bound to it, arrays, spreads and modules that export it, never found by a key
    or a variable's name. `depth = 0`: the value itself is the function (`context: ({ req }) => ...`).

    A function registered with `context_of` returns what the framework passes the functions
    registered as `context_of` on the same server at parameter `context_param` (Apollo's context
    object is every resolver's third argument). The server is the call itself, or the value at
    argument `server_arg` (`startStandaloneServer(server, { context })`)."""
    id: str
    call: List[str]                      # callee ids (globs): `@apollo/server.ApolloServer`
    registered_as: str
    arg: int = 0                         # the argument holding the value (or the options object)
    option: str = ""                     # the key of that options object holding the value
    depth: int = 0                       # object levels from the value to the functions
    leaf_keys: List[str] = field(default_factory=list)   # at the last level, an object's functions under these keys
    server_arg: Optional[int] = None
    context_of: str = ""
    context_param: int = 0
    description: str = ""


@dataclass
class AnnotatedQuery:
    """Java: an interface method whose annotation IS its implementation, a query text in which
    `substitution` (a pattern with a `name` group) splices a parameter into the statement
    (`[[annotated_query]]`; MyBatis `@Select("... ${name} ...")`). A parameter is named by its own
    name or by `param_name_annotation`'s value; with `lone_parameter`, a method with one parameter
    matches any substitution."""
    id: str
    annotations: List[str]
    substitution: Any                    # compiled pattern
    kind: str
    param_name_annotation: str = ""
    lone_parameter: bool = False
    description: str = ""


@dataclass
class RequiredFlag:
    """Java: an object handed to one of `escape` (`response.addCookie(c)`) without `setter(value)`
    having been called on it in the method is a finding of sink `kind` (`[[required_flag]]`): the
    flag's default is off. An object created inline at the escape call never had it set."""
    id: str
    types: List[str]
    escape: List[str]
    setter: str
    value: str
    kind: str
    description: str = ""


@dataclass
class DisabledProtection:
    """Java: a protection switched off through its configurer (`[[disabled_protection]]`): a
    `disable` method called on the result of a `configurer` call (`http.csrf().disable()`), or a
    `configurer` call given a customizer that only disables it (`csrf(c -> c.disable())`,
    `csrf(AbstractHttpConfigurer::disable)`)."""
    id: str
    configurer: List[str]
    disable: List[str]
    kind: str
    description: str = ""


@dataclass
class ReturnedResponseRule:
    """Python: the value a view of one of this pack's `entrypoints` returns is the response
    (`[[returned_response]]`): its body is a sink of `kind` when the Content-Type written beside
    it is one of `content_types`, or, when none is written, when the body is a `str` and the
    framework's `default_content_type` for a str body is one of them (Flask: text/html); with
    `default_needs_markup`, only when the body's literal text is markup (a tag)."""
    id: str
    entrypoints: List[str]
    kind: str
    content_types: List[str]
    default_content_type: str = ""
    default_needs_markup: bool = False
    description: str = ""


@dataclass
class HandlerReturn:
    """Java: the value a web handler returns is a sink of `kind` (`[[handler_return]]`): one built
    from a literal starting with `prefix` (Spring's `"redirect:" + url`), or, with
    `class_decorator`, a String returned by a handler of such a class not marked with
    `exclude_decorator` (a Spring MVC view name)."""
    id: str
    kind: str
    prefix: str = ""
    class_decorator: List[str] = field(default_factory=list)
    exclude_decorator: List[str] = field(default_factory=list)
    return_type: List[str] = field(default_factory=list)
    description: str = ""


@dataclass
class ServiceRegistration:
    """C#: a call that registers a dependency-injection service (`services.AddScoped<IRepo, Repo>()`,
    `AddDbContext<AppDb>()`): a handler parameter of that type is supplied by the container, not
    bound from the request (`[[service_registration]]`, read by entry points with
    `exclude_services`). The service is the `type_arg`-th type argument, the type of a `typeof(T)`
    at argument `typeof_arg`, or one of the fixed types the call always registers (`registers`)."""
    id: str
    call: List[str]                      # callee ids (globs)
    type_arg: Optional[int] = None
    typeof_arg: Optional[int] = None
    registers: List[str] = field(default_factory=list)
    description: str = ""


@dataclass
class ProvidedAction:
    """Request handlers a framework base class gives every subclass without the subclass writing
    them (`[[provided_action]]`): a DRF `ReadOnlyModelViewSet` serves `list` and `retrieve` over
    the class's `queryset`. The authorization hunt audits them as members of the class's unit,
    since a subclass that writes nothing still answers those requests; `decided_by` names the
    class attributes / hooks the framework's code reads to decide what such a request may touch."""
    id: str
    extends: List[str]                   # base-class globs (as written or resolved)
    actions: List[str]                   # handler method names the base provides
    decided_by: List[str] = field(default_factory=list)
    description: str = ""


@dataclass
class SameOriginCheck:
    """A call that is true exactly when its argument is a local URL, a path on this site (`/x`, not
    `//host` or `/\\host`): ASP.NET's `Url.IsLocalUrl(x)` (`[[same_origin_check]]`). Read as
    `x.startsWith("/") && !x.startsWith("//")`, which the redirect guard already understands."""
    id: str
    call: List[str]                      # callee ids (globs): `Microsoft.AspNetCore.Mvc.IUrlHelper.IsLocalUrl`
    description: str = ""


@dataclass
class RequestAttribute:
    """Java: a request attribute a filter stores (`request.setAttribute("tenant", v)` in a class
    implementing one of `writer_bases`) is what every `getAttribute("tenant")` on a request in the
    project reads (`[[request_attribute]]`; servlet filters run before the servlet)."""
    id: str
    writer_bases: List[str]
    request_types: List[str]
    set: str
    get: str
    description: str = ""


@dataclass
class OptionCall:
    """C/C++: a function whose meaning is the constant at `option_arg` (`curl_easy_setopt(h,
    CURLOPT_URL, x)`): its canonical id carries the constants written there
    (`curl_easy_setopt:CURLOPT_URL`) and `:off` when `value_arg` is 0/false/NULL, so a rule can match
    one meaning (`[[option_call]]`)."""
    id: str
    name: str
    option_arg: int
    value_arg: Optional[int] = None
    description: str = ""


@dataclass
class ContentTypeCall:
    """C++: a response writer whose content type is the argument at `arg` (`res.set_content(body,
    "text/html")`); with an HTML literal there the call is named `<name>:html`, which a sink rule
    targets (`[[content_type_call]]`)."""
    id: str
    method: str
    arg: int
    description: str = ""


@dataclass
class DeferredCall:
    """Python: a method that runs the function it is called on, later, with the same arguments
    (`[[deferred_call]]`): Celery's `task.delay(a, b)` is the call `task(a, b)` for taint."""
    id: str
    methods: List[str]
    description: str = ""


@dataclass
class Fluent:
    """JavaScript: methods that configure the object they are called on and return it
    (`[[fluent]]`), so `res.status(200).send(x)` is the call `res.send(x)`. With `roots`, a call
    of a root (`$("#x")`) is such an object too, and a method called on the chain is named
    `<name>.<method>` (`$("#x").find("li").html(v)` is `$.html`). `content_type` /
    `content_type_header` are the methods that set a response's content type (`type(v)`,
    `set("Content-Type", v)`): a literal type that is neither HTML nor XML makes the response
    not an HTML sink."""
    id: str
    methods: List[str]
    roots: List[str] = field(default_factory=list)
    name: str = ""
    content_type: List[str] = field(default_factory=list)
    content_type_header: List[str] = field(default_factory=list)
    description: str = ""


@dataclass
class ToolRegistration:
    """How a server library registers a tool the model may call (`[[tool_registration]]`), so
    `mcp_metadata.py` can read the text the model is shown (name, description, schema strings)
    and find the handler. Python: a decorator (`decorator` globs over the callee as written; the
    decorator's arguments count, plus the handler's `signature` and `docstring` when set) or a
    constructor call (`call`: the callee's last name part; only with one of `when_kwargs`), the
    tool's name in `name_kwarg`, its description-like keywords in `text_kwargs`. JavaScript: a
    method call (`method`) whose name is at `name_arg`, a description at `description_arg` when
    that argument is string-shaped, a config object at `config_arg` (fields `name_field`,
    `text_fields`, `handler_field`), else the handler at `handler_arg` (-1 is the last). Every
    string in the call's arguments counts, never one inside a function. `entrypoint` is the id
    of this pack's entry point whose procedures are the tools (`frame inventory`)."""
    id: str
    entrypoint: str = ""
    decorator: List[str] = field(default_factory=list)
    call: List[str] = field(default_factory=list)
    name_kwarg: str = ""
    text_kwargs: List[str] = field(default_factory=list)
    when_kwargs: List[str] = field(default_factory=list)
    docstring: bool = False
    signature: bool = False
    method: List[str] = field(default_factory=list)
    name_arg: Optional[int] = None
    description_arg: Optional[int] = None
    config_arg: Optional[int] = None
    name_field: str = ""
    text_fields: List[str] = field(default_factory=list)
    handler_arg: Optional[int] = None
    handler_field: str = ""
    description: str = ""


@dataclass
class CallbackParam:
    """A framework calls the functions registered through `registered_via` with a value of the
    origin `origin` at `position` (`[[callback_param]]`): Socket.IO's `io.on("connection",
    socket => ...)` hands in a socket, `fastify.register(plugin)` the instance. Calls on that
    parameter are then named after it (`socket.io.Socket.on`), so packs match them. `event`:
    only when the registration's first argument is one of these literals."""
    id: str
    registered_via: List[str]
    position: int
    origin: str
    event: List[str] = field(default_factory=list)
    description: str = ""


@dataclass
class Policy:
    """An infrastructure misconfiguration (`[[policy]]`, IaC packs only): `when` is a formula in
    the policy language (frame/iac/policy.py) over a resource's views; a resource of one of
    `resources` (type globs; empty: every resource that has the views the formula names) that
    the configuration makes satisfy it is a finding. `overrides`: policies this one replaces on a
    resource where both hold (a stricter version of the same rule)."""
    id: str
    title: str
    severity: str
    cwe: str
    when: str
    expr: Any = None                     # the parsed formula
    resources: List[str] = field(default_factory=list)
    overrides: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    description: str = ""


@dataclass
class Pack:
    name: str
    language: str
    description: str = ""
    detect_imports: List[str] = field(default_factory=list)
    detect_annotations: List[str] = field(default_factory=list)
    detect_extends: List[str] = field(default_factory=list)
    detect_files: List[str] = field(default_factory=list)          # file name globs
    detect_module_names: List[str] = field(default_factory=list)   # names assigned at module level
    detect_dependencies: List[str] = field(default_factory=list)   # npm packages the nearest package.json declares
    entrypoints: List[Entrypoint] = field(default_factory=list)
    rules: List[Rule] = field(default_factory=list)
    settings: List[Setting] = field(default_factory=list)
    functions: List[FunctionFact] = field(default_factory=list)
    lambda_handlers: List[LambdaHandler] = field(default_factory=list)
    fluents: List[Fluent] = field(default_factory=list)
    tool_registrations: List[ToolRegistration] = field(default_factory=list)
    request_types: Dict[str, Any] = field(default_factory=dict)    # id -> instructions.RequestType
    request_proxies: Dict[str, str] = field(default_factory=dict)  # Python: `flask.request` -> request type id
    callback_params: List[CallbackParam] = field(default_factory=list)
    registrations: List[Registration] = field(default_factory=list)
    deferred_calls: List[DeferredCall] = field(default_factory=list)
    wrappers: List[str] = field(default_factory=list)              # Python/JS: calls returning a handler wrapped
    auth_gates: List[str] = field(default_factory=list)            # decorators/annotations that authenticate a handler
    # Calls / annotations that protect a read-then-write from a concurrent request
    # (frame/sil/concurrency.py): {"call": [ids], "kind": lock | atomic | version | read,
    # "keys": [literal keys the call's arguments must hold, or none]}
    concurrency: List[Dict[str, Any]] = field(default_factory=list)
    # What limits how often a caller can try a guess (frame/sil/attempt_limits.py, the hunt's
    # `attempt_limit` check): {"call": [ids], "name": [last name parts], "kind": decorator |
    # middleware | call | global | exempt | attribute | state}
    rate_limits: List[Dict[str, Any]] = field(default_factory=list)
    # Rules of the application checked on every scan (frame/sil/invariants.py): {"id", "kind":
    # bound | guarded, "field", "model", "min", "max", "value", "call", "guarded_by", "function",
    # "cwe", "severity", "description"}
    invariants: List[Dict[str, Any]] = field(default_factory=list)
    identity_proxies: List[str] = field(default_factory=list)      # Python: module-level authenticated callers
    # Python: an OpenAPI operation dispatched to the function its operationId names (connexion):
    # (controller extension keys, the id the handler is registered as)
    operation_dispatch: List[Tuple[Tuple[str, ...], str]] = field(default_factory=list)
    # Python: a settings list of dotted paths registers what they name (Django's MIDDLEWARE):
    # (setting name, the id they are registered as)
    setting_registrations: List[Tuple[str, str]] = field(default_factory=list)
    returns: Dict[str, str] = field(default_factory=dict)          # call id -> the type of what it returns
    same_origin_checks: List[SameOriginCheck] = field(default_factory=list)
    provided_actions: List[ProvidedAction] = field(default_factory=list)
    service_registrations: List[ServiceRegistration] = field(default_factory=list)
    request_attributes: List[RequestAttribute] = field(default_factory=list)
    middleware_methods: List[str] = field(default_factory=list)    # JS [[middleware]]
    option_calls: List[OptionCall] = field(default_factory=list)
    content_type_calls: List[ContentTypeCall] = field(default_factory=list)
    annotated_queries: List[AnnotatedQuery] = field(default_factory=list)
    required_flags: List[RequiredFlag] = field(default_factory=list)
    disabled_protections: List[DisabledProtection] = field(default_factory=list)
    handler_returns: List[HandlerReturn] = field(default_factory=list)
    returned_responses: List[ReturnedResponseRule] = field(default_factory=list)   # Python
    injected_field_annotations: List[str] = field(default_factory=list)
    dict_queries: bool = False           # Python: in files this pack applies to, a dict literal is a query
    globals: Dict[str, str] = field(default_factory=dict)   # JS: a global the framework defines -> its value id
    # Python: calls whose first positional argument is a response body (flask.make_response,
    # flask.Response): a view returning one is read as returning that body, so [[returned_response]]
    # applies to the wrapped body (resolved canonical ids).
    response_body_calls: List[str] = field(default_factory=list)
    policies: List[Policy] = field(default_factory=list)
    origin: str = "builtin"              # builtin | path of the pack file

    @property
    def has_detect(self) -> bool:
        return bool(self.detect_imports or self.detect_annotations or self.detect_extends
                    or self.detect_files or self.detect_module_names or self.detect_dependencies)

    def applies_to_language(self, language: str) -> bool:
        if self.language == language:
            return True
        # a "javascript" pack also covers TypeScript; "c" also covers C++
        return (self.language == "javascript" and language == "typescript") or \
               (self.language == "c" and language == "cpp")


def _fail(origin: str, where: str, message: str) -> "PackError":
    return PackError(f"{origin}: {where}: {message}")


def _strings(origin: str, where: str, value: Any, *, allow_empty: bool = True) -> List[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _fail(origin, where, "expected a string or a list of strings")
    if not value and not allow_empty:
        raise _fail(origin, where, "must not be empty")
    return list(value)


def _ints(origin: str, where: str, value: Any) -> List[int]:
    if isinstance(value, int) and not isinstance(value, bool):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0
                                              for v in value):
        raise _fail(origin, where, "expected a non-negative integer or a list of them")
    return list(value)


def _request_types(origin: str, language: str, pack_name: str, pack, tables) -> None:
    """`[[request_type]]` entries: what a framework's request object holds. `objects` names the
    paths that hold another request object of the pack (resolved after all are read), `proxies`
    the module-level objects that are one inside a request (Python: `flask.request`)."""
    from frame.sil.instructions import RequestType
    raw: Dict[str, dict] = {}
    for i, t in enumerate(tables):
        where = f"[[request_type]] #{i + 1}"
        _check_keys(origin, where, t, _REQUEST_TYPE_KEYS)
        rid = t.get("id")
        if not isinstance(rid, str) or not rid or rid in raw:
            raise _fail(origin, f"{where}.id", "a new id is required")
        fields = _strings(origin, f"{where}.fields", t.get("fields", []))
        methods = _strings(origin, f"{where}.methods", t.get("methods", []))
        server = _strings(origin, f"{where}.server_state", t.get("server_state", []))
        objects = t.get("objects", {})
        if not isinstance(objects, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in objects.items()):
            raise _fail(origin, f"{where}.objects", "maps property paths to request type ids of this pack")
        if not fields and not methods and not objects:
            raise _fail(origin, where, "holds nothing: set fields, methods or objects")
        if fields == ["*"]:
            if methods:
                raise _fail(origin, where, 'with fields = ["*"] every method is client data too: no methods')
        elif "*" in fields or server:
            raise _fail(origin, where, 'server_state goes with fields = ["*"] (every property but those)')
        headers = _strings(origin, f"{where}.headers", t.get("headers", []))
        sessions = _strings(origin, f"{where}.sessions", t.get("sessions", []))
        identities = _strings(origin, f"{where}.identities", t.get("identities", []))
        proxies = _strings(origin, f"{where}.proxies", t.get("proxies", []))
        value_origin = t.get("origin", "")
        if not isinstance(value_origin, str) or (value_origin and not all(
                seg.isidentifier() for seg in value_origin.split("."))):
            raise _fail(origin, f"{where}.origin", "names the request object's value origin (`pyramid.request.Request`)")
        if proxies and language != "python":
            raise _fail(origin, f"{where}.proxies", "is for Python packs (module-level request proxies)")
        for path in fields + methods + server + headers + sessions + identities + list(objects) + proxies:
            if path != "*" and not all(seg.isidentifier() or seg.startswith("$") for seg in path.split(".")):
                raise _fail(origin, where, f"{path!r} is not a property path")

        def client(path: str) -> bool:
            head = path.split(".")
            if fields == ["*"]:
                return head[0] not in server
            return any(head[:len(f.split("."))] == f.split(".") for f in fields)
        kinds = t.get("kinds", {})
        if not isinstance(kinds, dict) or not all(isinstance(k, str) for k in kinds):
            raise _fail(origin, f"{where}.kinds", "maps property paths to source kinds")
        for path in kinds:
            if not client(path):
                raise _fail(origin, f"{where}.kinds", f"{path!r} is not one of its client fields")
        for path in headers:
            if not client(path):
                raise _fail(origin, f"{where}.headers", f"{path!r} is not one of its client fields")
        for path in sessions:
            if client(path):
                raise _fail(origin, f"{where}.sessions", f"{path!r} is client data, not the server's session")
        for path in identities:
            if client(path) or "." in path:
                raise _fail(origin, f"{where}.identities", f"{path!r} is not a server-state name (the authenticated caller)")
        raw[rid] = dict(t, fields=fields, methods=methods, server_state=server, objects=objects,
                        headers=headers, sessions=sessions, identities=identities, proxies=proxies, kinds=kinds,
                        where=where,
                        value_origin=value_origin)
    built: Dict[str, Any] = {}

    def build(rid: str, stack: Tuple[str, ...]) -> Any:
        if rid in built:
            return built[rid]
        t = raw[rid]
        if rid in stack:
            raise _fail(origin, f"{t['where']}.objects", f"request types hold each other ({' -> '.join(stack + (rid,))})")
        objs = []
        for path, other in t["objects"].items():
            if other not in raw:
                raise _fail(origin, f"{t['where']}.objects", f"names no [[request_type]] of this pack ({other})")
            objs.append((tuple(path.split(".")), build(other, stack + (rid,))))
        fields = t["fields"]
        built[rid] = RequestType(
            name=f"{language}/{pack_name}:{rid}",
            fields=() if fields == ["*"] else tuple(tuple(f.split(".")) for f in fields),
            methods=tuple(tuple(m.split(".")) for m in t["methods"]),
            all_fields=fields == ["*"], server_state=tuple(t["server_state"]),
            kinds=tuple((tuple(path.split(".")), _taint_kind_value(_source_kind(origin, f"{t['where']}.kinds", k)))
                        for path, k in t["kinds"].items()),
            objects=tuple(objs), headers=tuple(tuple(h.split(".")) for h in t["headers"]),
            sessions=tuple(tuple(h.split(".")) for h in t["sessions"]), identities=tuple(t["identities"]),
            origin=t["value_origin"])
        return built[rid]
    for rid in raw:
        pack.request_types[rid] = build(rid, ())
        for proxy in raw[rid]["proxies"]:
            if proxy in pack.request_proxies:
                raise _fail(origin, f"{raw[rid]['where']}.proxies", f"{proxy} is already a proxy of this pack")
            pack.request_proxies[proxy] = rid


def _check_keys(origin: str, where: str, table: Dict[str, Any], allowed: set) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise _fail(origin, where, f"unknown key(s) {unknown}; allowed: {sorted(allowed)}")


_REQUIRES_OPERATIONS = ("free", "call", "read", "lifetime")
_WHEN_OPS = ("lt", "le", "gt", "ge", "eq", "ne")
_NAME_PATH = r"[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*"


def _lifetime_phase(origin: str, where: str, phase: Any, positions: tuple) -> Dict[str, Any]:
    """One phase of a lifetime invariant: a `call` (name or list) and the named argument
    positions (0-based integers): `holder`/`referent` for establish, `referent` for free."""
    if not isinstance(phase, dict):
        raise _fail(origin, where, f"needs a table with `call` and {', '.join(positions)}")
    _check_keys(origin, where, phase, {"call", *positions})
    out: Dict[str, Any] = {"calls": _strings(origin, f"{where}.call", phase.get("call", []), allow_empty=False)}
    for p in positions:
        v = phase.get(p)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise _fail(origin, where, f"{p} must be a 0-based argument position (an integer)")
        out[p] = v
    return out


def _invariant_requires(origin: str, where: str, t: Dict[str, Any], entry: Dict[str, Any]) -> None:
    """Validate a C/C++ `requires` invariant. An `operation` is allowed only on paths
    that establish `when`:

      operation = "free", subject = "<field path>"   a free of that lvalue
      operation = "call", call = ["<glob>", ...]      a call to one of those callees
      operation = "read", subject = "<array field>"   an element read of that array

    `when` is one of: a comparison of a sibling value against a constant
    (`{var, op, value}`), a type check the value must pass (`{holds = "<call>"}`), or,
    for a read, a bound on the element index against a sibling field (`{op, bound}`,
    e.g. `index < length`). Rejects the bound / guarded keys so the families never mix."""
    for key in ("field", "model", "min", "max", "value", "guarded_by"):
        if key in t:
            raise _fail(origin, where, f"{key} is for bound / guarded invariants, not `requires`")
    op = t.get("operation")
    if op not in _REQUIRES_OPERATIONS:
        raise _fail(origin, where, f"operation must be one of {', '.join(_REQUIRES_OPERATIONS)}")
    entry["operation"] = op
    if op == "lifetime":
        for key in ("subject", "call", "when"):
            if key in t:
                raise _fail(origin, where, f"{key} is not used by operation = \"lifetime\"")
        entry["establish"] = _lifetime_phase(origin, f"{where}.establish", t.get("establish"), ("holder", "referent"))
        entry["free"] = _lifetime_phase(origin, f"{where}.free", t.get("free"), ("referent",))
        return
    if op == "call":
        if "subject" in t:
            raise _fail(origin, where, "subject is for operation = \"free\" / \"read\"; a call names `call`")
        entry["call"] = _strings(origin, f"{where}.call", t.get("call", []), allow_empty=False)
    else:                                    # operation == "free" or "read"
        if "call" in t:
            raise _fail(origin, where, "call is for operation = \"call\"")
        subject = t.get("subject")
        if not isinstance(subject, str) or not re.fullmatch(_NAME_PATH, subject or ""):
            raise _fail(origin, where, "subject must be a field path as the code writes it (e.g. `pdata` or `data`)")
        entry["subject"] = subject
    when = t.get("when")
    if not isinstance(when, dict):
        raise _fail(origin, where, "a `requires` invariant needs `when = { var, op, value }`, `{ holds = ... }` or `{ op, bound }`")
    if "holds" in when:
        _check_keys(origin, f"{where}.when", when, {"holds"})
        holds = when.get("holds")
        if not isinstance(holds, str) or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", holds or ""):
            raise _fail(origin, f"{where}.when", "holds must be the name of a predicate call (e.g. `json_object_is_type`)")
        entry["when"] = {"holds": holds}
        return
    if "bound" in when:
        if op != "read":
            raise _fail(origin, f"{where}.when", "a `bound` condition is for operation = \"read\"")
        _check_keys(origin, f"{where}.when", when, {"op", "bound"})
        if when.get("op") not in _WHEN_OPS:
            raise _fail(origin, f"{where}.when", f"op must be one of {', '.join(_WHEN_OPS)}")
        bound = when.get("bound")
        if not isinstance(bound, str) or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", bound or ""):
            raise _fail(origin, f"{where}.when", "bound must be a sibling field name (e.g. `length`)")
        entry["when"] = {"op": when["op"], "bound": bound}
        return
    _check_keys(origin, f"{where}.when", when, {"var", "op", "value", "required"})
    var = when.get("var")
    if not isinstance(var, str) or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", var or ""):
        raise _fail(origin, f"{where}.when", "var must be a name (the guard variable, e.g. `len`)")
    if when.get("op") not in _WHEN_OPS:
        raise _fail(origin, f"{where}.when", f"op must be one of {', '.join(_WHEN_OPS)}")
    val = when.get("value")
    if isinstance(val, bool) or not isinstance(val, int):
        raise _fail(origin, f"{where}.when", "value must be an integer")
    out = {"var": var, "op": when["op"], "value": val}
    if "required" in when:                   # a path that never mentions the guard is refuted, not undecided
        if not isinstance(when.get("required"), bool):
            raise _fail(origin, f"{where}.when", "required must be true or false")
        out["required"] = when["required"]
    entry["when"] = out


def _taint_kind_value(kind: str) -> str:
    """A pack's source kind as the TaintKind value (`file_input` is `file`)."""
    return {"user_input": "user", "network_input": "network", "file_input": "file"}.get(kind, kind)


def _sink_kind(origin: str, where: str, value: Any) -> str:
    if not isinstance(value, str) or value not in _SINK_KINDS:
        raise _fail(origin, where, f"unknown sink kind {value!r}; known: {sorted(_SINK_KINDS)}")
    return value


def _source_kind(origin: str, where: str, value: Any) -> str:
    if not isinstance(value, str) or value not in _SOURCE_KINDS:
        raise _fail(origin, where, f"unknown source kind {value!r}; known: {sorted(_SOURCE_KINDS)}")
    return value


def _patterns(origin: str, where: str, table: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    call = _strings(origin, f"{where}.call", table["call"]) if "call" in table else []
    name = _strings(origin, f"{where}.name", table["name"]) if "name" in table else []
    if not call and not name:
        raise _fail(origin, where, "needs `call` (canonical id) and/or `name` (textual call name)")
    for p in call + name:
        if not p or p.strip() != p or " " in p:
            raise _fail(origin, where, f"bad pattern {p!r}")
    return call, name


def parse_pack(data: Dict[str, Any], origin: str = "builtin") -> Pack:
    """Validate a parsed TOML document and build a Pack. Raises PackError."""
    _check_keys(origin, "top level", data, _TOP_KEYS)
    head = data.get("pack")
    if not isinstance(head, dict):
        raise _fail(origin, "[pack]", "missing the [pack] table")
    _check_keys(origin, "[pack]", head, _PACK_KEYS)
    name, language = head.get("name"), head.get("language")
    if not isinstance(name, str) or not name:
        raise _fail(origin, "[pack].name", "required")
    if language not in LANGUAGES:
        raise _fail(origin, "[pack].language", f"must be one of {list(LANGUAGES)}")
    pack = Pack(name=name, language=language, description=str(head.get("description", "")), origin=origin)
    if "globals" in head:
        g = head["globals"]
        if language != "javascript" or not isinstance(g, dict) or not all(
                isinstance(k, str) and k.isidentifier() and isinstance(v, str) and v for k, v in g.items()):
            raise _fail(origin, "[pack].globals", "maps global names to value ids, in a JavaScript pack")
        pack.globals = dict(g)
    if "dict_queries" in head:
        if not isinstance(head["dict_queries"], bool) or language != "python":
            raise _fail(origin, "[pack].dict_queries", "is true or false, in a Python pack")
        pack.dict_queries = head["dict_queries"]
    if "response_body_calls" in head:
        if language != "python":
            raise _fail(origin, "[pack].response_body_calls", "is a Python pack field")
        pack.response_body_calls = _strings(origin, "[pack].response_body_calls", head["response_body_calls"])
    detect = head.get("detect", {})
    if not isinstance(detect, dict):
        raise _fail(origin, "[pack].detect", "expected a table")
    _check_keys(origin, "[pack].detect", detect, _DETECT_KEYS)
    pack.detect_imports = _strings(origin, "detect.imports", detect.get("imports", []))
    pack.detect_annotations = _strings(origin, "detect.annotations", detect.get("annotations", []))
    pack.detect_extends = _strings(origin, "detect.extends", detect.get("extends", []))
    pack.detect_files = _strings(origin, "detect.files", detect.get("files", []))
    pack.detect_module_names = _strings(origin, "detect.module_names", detect.get("module_names", []))
    pack.detect_dependencies = _strings(origin, "detect.dependencies", detect.get("dependencies", []))
    if pack.detect_dependencies and language not in ("javascript", "typescript"):
        raise _fail(origin, "detect.dependencies", "reads package.json: for JavaScript packs")

    _request_types(origin, language, name, pack, data.get("request_type", []))

    for i, t in enumerate(data.get("entrypoint", [])):
        where = f"[[entrypoint]] #{i + 1}"
        _check_keys(origin, where, t, _ENTRY_KEYS)
        e = Entrypoint(id=str(t.get("id", f"{name}-entry-{i + 1}")), description=str(t.get("description", "")))
        for key in ("decorator", "class_decorator", "extends", "method", "registered_via", "event", "param_annotation", "param_type",
                    "exclude_param", "exclude_param_type", "exclude_param_annotation", "tainted_param_type", "field_annotation", "class_name",
                    "modifiers", "exclude_modifiers", "exclude_decorator", "exclude_method", "first_param",
                    "module_path", "exports", "directives", "body_directives"):
            if key in t:
                setattr(e, key, _strings(origin, f"{where}.{key}", t[key]))
        if "annotation" in t:                                   # alias of decorator
            e.decorator += _strings(origin, f"{where}.annotation", t["annotation"])
        if "class_annotation" in t:
            e.class_decorator += _strings(origin, f"{where}.class_annotation", t["class_annotation"])
        positions = t.get("param_positions", [])
        if not isinstance(positions, list) or not all(isinstance(i, int) and not isinstance(i, bool) and i >= 0
                                                      for i in positions):
            raise _fail(origin, f"{where}.param_positions", "must be a list of parameter positions (0-based)")
        e.param_positions = list(positions)
        start = t.get("params_from", 0)
        if not isinstance(start, int) or isinstance(start, bool) or start < 0:
            raise _fail(origin, f"{where}.params_from", "must be a parameter position (0-based)")
        e.params_from = start
        params = t.get("params", "all" if (e.param_positions or e.params_from) else "none")  # positions select
        if isinstance(params, str):
            if params not in ("all", "annotated", "typed", "none"):
                raise _fail(origin, f"{where}.params", "must be all | annotated | typed | none | [names]")
        else:
            params = _strings(origin, f"{where}.params", params)
        e.params = params
        if params == "annotated" and not e.param_annotation:
            raise _fail(origin, where, "params = \"annotated\" needs param_annotation")
        if params == "typed" and not e.param_type:
            raise _fail(origin, where, "params = \"typed\" needs param_type")
        fields = t.get("fields", False)
        if fields is True:
            fields = "all"
        if fields is False:
            fields = ""
        if fields not in ("", "all", "annotated", "settable"):
            raise _fail(origin, f"{where}.fields", "must be true | false | all | annotated | settable")
        if (fields == "annotated") != bool(e.field_annotation):
            raise _fail(origin, where, "fields = \"annotated\" and field_annotation go together")
        e.fields = fields
        e.kind = _source_kind(origin, f"{where}.kind", t.get("kind", "user_input"))
        if "origin" in t:
            if not isinstance(t["origin"], str) or not t["origin"]:
                raise _fail(origin, f"{where}.origin", "needs the value's id (`express.Response`)")
            if "request_type" in t or "kind" in t:
                raise _fail(origin, where, "an origin entry point names what a parameter is: no request_type or kind")
            e.origin = t["origin"]
        if "exclude_services" in t:
            if not isinstance(t["exclude_services"], bool):
                raise _fail(origin, f"{where}.exclude_services", "must be true or false")
            if language != "csharp":
                raise _fail(origin, f"{where}.exclude_services", "is for C# packs (dependency injection)")
            e.exclude_services = t["exclude_services"]
        for key in ("receiver", "unbound"):
            if key in t:
                if not isinstance(t[key], bool):
                    raise _fail(origin, f"{where}.{key}", "must be true or false")
                if language != "python":
                    raise _fail(origin, f"{where}.{key}", "is for Python packs (a method's explicit receiver)")
                setattr(e, key, t[key])
        if "route_syntax" in t:
            if t["route_syntax"] not in ROUTE_SYNTAXES:
                raise _fail(origin, f"{where}.route_syntax", f"must be one of {sorted(ROUTE_SYNTAXES)}")
            if not (e.decorator or e.registered_via):
                raise _fail(origin, where, "route_syntax reads the rule from the decorator that registers the "
                                           "function: needs decorator or registered_via")
            e.route_syntax = t["route_syntax"]
            e.route_args = _strings(origin, f"{where}.route_args", t.get("route_args", ["0"]), allow_empty=False)
        elif "route_args" in t:
            raise _fail(origin, f"{where}.route_args", "goes with route_syntax")
        if e.receiver and (e.unbound or e.param_positions or e.params_from or isinstance(params, list)):
            raise _fail(origin, where, "receiver = true selects the bound receiver: no positions, names or unbound")
        if "request_type" in t:
            if t["request_type"] not in pack.request_types:
                raise _fail(origin, f"{where}.request_type", f"names no [[request_type]] of this pack ({t['request_type']})")
            if "kind" in t:
                raise _fail(origin, where, "a request_type entry point makes request objects: no kind")
            e.request_type = t["request_type"]
        for key in ("arity", "exclude_arity"):
            if key in t:
                v = t[key]
                if not isinstance(v, list) or not v or not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0
                                                               for n in v):
                    raise _fail(origin, f"{where}.{key}", "must be a list of parameter counts")
                setattr(e, key, list(v))
        if not (e.decorator or e.class_decorator or e.extends or e.method or e.registered_via or e.class_name
                or e.first_param or e.exports or e.directives or e.body_directives):
            raise _fail(origin, where, "needs at least one of decorator/annotation, class_decorator, "
                                       "extends, class_name, method, registered_via, first_param, exports")
        if e.module_path and not e.exports:
            raise _fail(origin, where, "module_path goes with exports (what a file-system convention dispatches to)")
        if params == "none" and not e.fields and not e.tainted_param_type and not e.origin and not e.receiver:
            raise _fail(origin, where, "taints nothing: set params, fields or tainted_param_type")
        pack.entrypoints.append(e)

    def rules(table_name: str, keys: set) -> None:
        for i, t in enumerate(data.get(table_name, [])):
            where = f"[[{table_name}]] #{i + 1}"
            _check_keys(origin, where, t, keys)
            call, names = _patterns(origin, where, t)
            r = Rule(role=table_name, call=call, name=names, description=str(t.get("description", "")))
            if table_name == "source":
                r.kind = _source_kind(origin, f"{where}.kind", t.get("kind", "user_input"))
                r.out_args = _ints(origin, f"{where}.out_args", t["out_args"]) if "out_args" in t else []
            elif table_name == "sink":
                r.kind = _sink_kind(origin, f"{where}.kind", t.get("kind"))
                r.args = _ints(origin, f"{where}.args", t["args"]) if "args" in t else [0]
                r.arg_names = _strings(origin, f"{where}.arg_names", t.get("arg_names", []))
                if not isinstance(t.get("json_for_literals", False), bool):
                    raise _fail(origin, f"{where}.json_for_literals", "must be true or false")
                r.json_for_literals = t.get("json_for_literals", False)
                by_key = t.get("kind_by_key", {})
                if not isinstance(by_key, dict) or not all(isinstance(k, str) and k for k in by_key):
                    raise _fail(origin, f"{where}.kind_by_key", "must map object keys to sink kinds")
                r.kind_by_key = {k: _sink_kind(origin, f"{where}.kind_by_key.{k}", v) for k, v in by_key.items()}
                if not isinstance(t.get("renders_view", False), bool):
                    raise _fail(origin, f"{where}.renders_view", "must be true or false")
                r.renders_view = t.get("renders_view", False)
                if not isinstance(t.get("property", False), bool):
                    raise _fail(origin, f"{where}.property", "must be true or false")
                r.property = t.get("property", False)
                if r.property and (not r.call or r.name or "args" in t):
                    raise _fail(origin, where, "a property sink names the property by `call` id only, with no args")
                wk = t.get("when_kwarg")
                if wk is not None:
                    if not (isinstance(wk, dict) and set(wk) == {"name", "value"}
                            and all(isinstance(v, str) for v in wk.values())):
                        raise _fail(origin, f"{where}.when_kwarg", 'expected { name = "...", value = "..." }')
                    r.when_kwarg = (wk["name"], wk["value"])
            elif table_name == "sanitizer":
                r.kinds = [_sink_kind(origin, f"{where}.kinds", k)
                           for k in _strings(origin, f"{where}.kinds", t.get("kinds", []), allow_empty=False)]
            else:
                r.propagate_from = _ints(origin, f"{where}.from", t["from"]) if "from" in t else []
                r.receiver = bool(t.get("receiver", False))
                r.propagate_to = t.get("to", "return")
                if r.propagate_to != "return" and not (isinstance(r.propagate_to, str)
                                                       and r.propagate_to.startswith("arg")
                                                       and r.propagate_to[3:].isdigit()):
                    raise _fail(origin, f"{where}.to", 'must be "return" or "arg<N>"')
                if not r.propagate_from and not r.receiver:
                    raise _fail(origin, where, "needs `from` and/or `receiver = true`")
            pack.rules.append(r)

    rules("source", _SOURCE_KEYS)
    rules("sink", _SINK_KEYS)
    rules("sanitizer", _SANITIZER_KEYS)
    rules("propagator", _PROPAGATOR_KEYS)

    for i, t in enumerate(data.get("setting", [])):
        where = f"[[setting]] #{i + 1}"
        _check_keys(origin, where, t, _SETTING_KEYS)
        if t.get("kind") not in SETTING_KINDS:
            raise _fail(origin, f"{where}.kind", f"must be one of {list(SETTING_KINDS)}")
        if t.get("at") not in SETTING_PLACES:
            raise _fail(origin, f"{where}.at", f"must be one of {list(SETTING_PLACES)}")
        if not isinstance(t.get("value"), bool):
            raise _fail(origin, f"{where}.value", "must be true or false (the value that switches it off)")
        if "values" in t and t.get("at") != "member":
            raise _fail(origin, f"{where}.values", 'only at = "member" (C# enum values such as CookieSecurePolicy.None)')
        st = Setting(id=str(t.get("id", f"{name}-setting-{i + 1}")), kind=t["kind"], at=t["at"],
                     keys=_strings(origin, f"{where}.keys", t.get("keys", []), allow_empty=False),
                     value=t["value"], description=str(t.get("description", "")),
                     call=_strings(origin, f"{where}.call", t.get("call", [])),
                     receiver=_strings(origin, f"{where}.receiver", t.get("receiver", [])),
                     values=_strings(origin, f"{where}.values", t.get("values", [])))
        if st.at in ("kwarg", "property") and not st.call:
            raise _fail(origin, where, f'at = "{st.at}" needs call')
        if st.at in ("subscript", "member") and not st.receiver:
            raise _fail(origin, where, f'at = "{st.at}" needs receiver')
        if st.at == "member" and language != "csharp":
            raise _fail(origin, where, 'at = "member" is for C# packs (a property assignment or initializer member)')
        pack.settings.append(st)

    from frame.sil.specs.tables import ALLOCATION_KINDS, RELEASE_KINDS
    for i, t in enumerate(data.get("function", [])):
        where = f"[[function]] #{i + 1}"
        _check_keys(origin, where, t, _FUNCTION_KEYS)
        if language not in ("c", "cpp") and set(t) - {"name", "noreturn", "description"}:
            raise _fail(origin, where, "outside C and C++ a [[function]] states only noreturn")
        if not isinstance(t.get("name"), str) or not t["name"]:
            raise _fail(origin, f"{where}.name", "needs the function's name")
        for key, kinds in (("allocates", ALLOCATION_KINDS), ("frees", RELEASE_KINDS)):
            if key in t and t[key] not in kinds:
                raise _fail(origin, f"{where}.{key}", f"must be one of {sorted(kinds)}")
        via = t.get("allocates_via")
        if via is not None and (not isinstance(via, int) or isinstance(via, bool) or via < 0):
            raise _fail(origin, f"{where}.allocates_via", "must be an argument position")
        frees_arg = t.get("frees_arg", 0)
        if not isinstance(frees_arg, int) or isinstance(frees_arg, bool) or frees_arg < 0:
            raise _fail(origin, f"{where}.frees_arg", "must be an argument position")
        if "frees_arg" in t and not t.get("frees"):
            raise _fail(origin, f"{where}.frees_arg", "only meaningful with frees")
        derefs = t.get("dereferences", [])
        if not isinstance(derefs, list) or not all(isinstance(d, int) and not isinstance(d, bool) and d >= -1
                                                    for d in derefs):
            raise _fail(origin, f"{where}.dereferences", "must be argument positions (-1: every one)")
        for flag in ("noreturn", "may_longjmp", "writes_headers"):
            if not isinstance(t.get(flag, False), bool):
                raise _fail(origin, f"{where}.{flag}", "must be true or false")
        fact = FunctionFact(name=t["name"], allocates=t.get("allocates", ""), frees=t.get("frees", ""),
                            frees_arg=frees_arg, allocates_via=via, noreturn=t.get("noreturn", False),
                            may_longjmp=t.get("may_longjmp", False), dereferences=list(derefs),
                            writes_headers=t.get("writes_headers", False),
                            description=str(t.get("description", "")))
        if not (fact.allocates or fact.frees or fact.noreturn or fact.may_longjmp
                or fact.dereferences or fact.writes_headers):
            raise _fail(origin, where,
                        "states nothing: set allocates, frees, noreturn, may_longjmp, dereferences or writes_headers")
        pack.functions.append(fact)

    for i, t in enumerate(data.get("lambda_handler", [])):
        where = f"[[lambda_handler]] #{i + 1}"
        _check_keys(origin, where, t, _LAMBDA_KEYS)
        if language != "java":
            raise _fail(origin, where, "lambda handlers are for Java packs")
        for key in ("methods", "param_types"):
            if key not in t:
                raise _fail(origin, where, f"needs {key}")
        if not isinstance(t.get("qualified", False), bool):
            raise _fail(origin, f"{where}.qualified", "must be true or false")
        handler = LambdaHandler(
            id=str(t.get("id", f"{name}-lambda-{i + 1}")),
            methods=_strings(origin, f"{where}.methods", t["methods"]),
            param_types=_strings(origin, f"{where}.param_types", t["param_types"]),
            qualified=t.get("qualified", False),
            imports=_strings(origin, f"{where}.imports", t["imports"]) if "imports" in t else [],
            description=str(t.get("description", "")))
        if not handler.methods or not handler.param_types:
            raise _fail(origin, where, "methods and param_types must not be empty")
        if not (handler.imports or pack.detect_imports):
            raise _fail(origin, where, "needs imports, or the pack's detect.imports, to say when it applies")
        pack.lambda_handlers.append(handler)

    for table, keys in _JAVA_KIND_KEYS.items():
        for i, t in enumerate(data.get(table, [])):
            where = f"[[{table}]] #{i + 1}"
            _check_keys(origin, where, t, keys)
            if language != "java":
                raise _fail(origin, where, f"{table} entries are for Java packs")
            eid = str(t.get("id", f"{name}-{table}-{i + 1}"))
            desc = str(t.get("description", ""))

            def need(*ks, t=t, where=where):
                for k in ks:
                    if not t.get(k):
                        raise _fail(origin, where, f"needs {k}")
            if table == "injected_field":
                need("annotations")
                pack.injected_field_annotations += _strings(origin, f"{where}.annotations", t["annotations"])
                continue
            need("kind")
            kind = _sink_kind(origin, f"{where}.kind", t["kind"])
            if table == "annotated_query":
                need("annotations", "substitution")
                try:
                    rx = re.compile(t["substitution"])
                except (re.error, TypeError) as err:
                    raise _fail(origin, f"{where}.substitution", f"does not compile: {err}")
                if "name" not in rx.groupindex:
                    raise _fail(origin, f"{where}.substitution", "needs a (?P<name>...) group")
                if not isinstance(t.get("lone_parameter", False), bool):
                    raise _fail(origin, f"{where}.lone_parameter", "must be true or false")
                pack.annotated_queries.append(AnnotatedQuery(
                    id=eid, annotations=_strings(origin, f"{where}.annotations", t["annotations"]), substitution=rx,
                    kind=kind, param_name_annotation=str(t.get("param_name_annotation", "")),
                    lone_parameter=t.get("lone_parameter", False), description=desc))
            elif table == "required_flag":
                need("types", "escape", "setter", "value")
                pack.required_flags.append(RequiredFlag(
                    id=eid, types=_strings(origin, f"{where}.types", t["types"]),
                    escape=_strings(origin, f"{where}.escape", t["escape"]), setter=str(t["setter"]),
                    value=str(t["value"]), kind=kind, description=desc))
            elif table == "disabled_protection":
                need("configurer", "disable")
                pack.disabled_protections.append(DisabledProtection(
                    id=eid, configurer=_strings(origin, f"{where}.configurer", t["configurer"]),
                    disable=_strings(origin, f"{where}.disable", t["disable"]), kind=kind, description=desc))
            else:
                if not (t.get("prefix") or t.get("class_decorator")):
                    raise _fail(origin, where, "needs prefix or class_decorator")
                pack.handler_returns.append(HandlerReturn(
                    id=eid, kind=kind, prefix=str(t.get("prefix", "")),
                    class_decorator=_strings(origin, f"{where}.class_decorator", t.get("class_decorator", [])),
                    exclude_decorator=_strings(origin, f"{where}.exclude_decorator", t.get("exclude_decorator", [])),
                    return_type=_strings(origin, f"{where}.return_type", t.get("return_type", [])),
                    description=desc))

    def _position(where, value):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise _fail(origin, where, "must be an argument position (0-based)")
        return value

    for i, t in enumerate(data.get("option_call", [])):
        where = f"[[option_call]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "name", "option_arg", "value_arg", "description"})
        if language not in ("c", "cpp"):
            raise _fail(origin, where, "option calls are for C and C++ packs")
        if not isinstance(t.get("name"), str) or not t["name"]:
            raise _fail(origin, f"{where}.name", "needs the function's name")
        pack.option_calls.append(OptionCall(
            id=str(t.get("id", f"{name}-option-{i + 1}")), name=t["name"],
            option_arg=_position(f"{where}.option_arg", t.get("option_arg")),
            value_arg=_position(f"{where}.value_arg", t["value_arg"]) if "value_arg" in t else None,
            description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("content_type_call", [])):
        where = f"[[content_type_call]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "method", "arg", "description"})
        if language != "cpp":
            raise _fail(origin, where, "content-type calls are for C++ packs")
        if not isinstance(t.get("method"), str) or not t["method"]:
            raise _fail(origin, f"{where}.method", "needs the method's name")
        pack.content_type_calls.append(ContentTypeCall(
            id=str(t.get("id", f"{name}-content-type-{i + 1}")), method=t["method"],
            arg=_position(f"{where}.arg", t.get("arg")), description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("request_attribute", [])):
        where = f"[[request_attribute]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "writer_bases", "request_types", "set", "get", "description"})
        if language != "java":
            raise _fail(origin, where, "request attributes are for Java packs")
        for k in ("writer_bases", "request_types", "set", "get"):
            if not t.get(k):
                raise _fail(origin, where, f"needs {k}")
        pack.request_attributes.append(RequestAttribute(
            id=str(t.get("id", f"{name}-request-attribute-{i + 1}")),
            writer_bases=_strings(origin, f"{where}.writer_bases", t["writer_bases"]),
            request_types=_strings(origin, f"{where}.request_types", t["request_types"]),
            set=str(t["set"]), get=str(t["get"]), description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("middleware", [])):
        where = f"[[middleware]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "methods", "description"})
        if language != "javascript":
            raise _fail(origin, where, "middleware registration is for JavaScript packs")
        if not t.get("methods"):
            raise _fail(origin, where, "needs methods")
        pack.middleware_methods += _strings(origin, f"{where}.methods", t["methods"])

    for i, t in enumerate(data.get("returned_response", [])):
        where = f"[[returned_response]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "entrypoints", "kind", "content_types", "default_content_type",
                                       "default_needs_markup", "description"})
        if language != "python":
            raise _fail(origin, where, "returned responses are for Python packs")
        for k in ("entrypoints", "kind", "content_types"):
            if not t.get(k):
                raise _fail(origin, where, f"needs {k}")
        known = {e.id for e in pack.entrypoints}
        entries = _strings(origin, f"{where}.entrypoints", t["entrypoints"], allow_empty=False)
        unknown = [e for e in entries if e not in known]
        if unknown:
            raise _fail(origin, where, f"names entry points this pack does not define: {unknown}")
        pack.returned_responses.append(ReturnedResponseRule(
            id=str(t.get("id", f"{name}-returned-response-{i + 1}")), entrypoints=entries,
            kind=_sink_kind(origin, f"{where}.kind", t["kind"]),
            content_types=[c.lower() for c in _strings(origin, f"{where}.content_types", t["content_types"],
                                                       allow_empty=False)],
            default_content_type=str(t.get("default_content_type", "")).lower(),
            default_needs_markup=bool(t.get("default_needs_markup", False)),
            description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("provided_action", [])):
        where = f"[[provided_action]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "extends", "actions", "decided_by", "description", "references"})
        pack.provided_actions.append(ProvidedAction(
            id=str(t.get("id", f"{name}-provided-{i + 1}")),
            extends=_strings(origin, f"{where}.extends", t.get("extends", []), allow_empty=False),
            actions=_strings(origin, f"{where}.actions", t.get("actions", []), allow_empty=False),
            decided_by=_strings(origin, f"{where}.decided_by", t.get("decided_by", [])),
            description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("same_origin_check", [])):
        where = f"[[same_origin_check]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "call", "description"})
        if language != "csharp":
            raise _fail(origin, where, "same-origin checks are for C# packs")
        if not t.get("call"):
            raise _fail(origin, where, "needs call (the method's callee ids)")
        pack.same_origin_checks.append(SameOriginCheck(id=str(t.get("id", f"{name}-same-origin-{i + 1}")),
                                                       call=_strings(origin, f"{where}.call", t["call"]),
                                                       description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("service_registration", [])):
        where = f"[[service_registration]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "call", "type_arg", "typeof_arg", "registers", "description"})
        if language != "csharp":
            raise _fail(origin, where, "service registrations are for C# packs")
        if not t.get("call"):
            raise _fail(origin, where, "needs call (the registering method's callee ids)")
        for key in ("type_arg", "typeof_arg"):
            v = t.get(key)
            if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
                raise _fail(origin, f"{where}.{key}", "must be a position (0-based)")
        registers = _strings(origin, f"{where}.registers", t.get("registers", []))
        if t.get("type_arg") is None and t.get("typeof_arg") is None and not registers:
            raise _fail(origin, where, "registers nothing: set type_arg, typeof_arg or registers")
        pack.service_registrations.append(ServiceRegistration(
            id=str(t.get("id", f"{name}-service-{i + 1}")), call=_strings(origin, f"{where}.call", t["call"]),
            type_arg=t.get("type_arg"), typeof_arg=t.get("typeof_arg"), registers=registers,
            description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("returns", [])):
        where = f"[[returns]] #{i + 1}"
        _check_keys(origin, where, t, {"call", "type", "description", "references"})
        call, typ = t.get("call"), t.get("type")
        if not (isinstance(call, str) and call and isinstance(typ, str) and typ):
            raise _fail(origin, where, "needs call (an id) and type (what it returns)")
        pack.returns[call] = typ

    for i, t in enumerate(data.get("setting_registration", [])):
        where = f"[[setting_registration]] #{i + 1}"
        _check_keys(origin, where, t, {"setting", "registered_as", "description", "references"})
        if language != "python":
            raise _fail(origin, where, "settings of dotted paths are for Python packs")
        setting, as_ = t.get("setting"), t.get("registered_as")
        if not (isinstance(setting, str) and setting.isidentifier()) or not (isinstance(as_, str) and as_):
            raise _fail(origin, where, "needs setting (a module-level name) and registered_as")
        pack.setting_registrations.append((setting, as_))

    for i, t in enumerate(data.get("operation_dispatch", [])):
        where = f"[[operation_dispatch]] #{i + 1}"
        _check_keys(origin, where, t, {"controller_keys", "registered_as", "description", "references"})
        if language != "python":
            raise _fail(origin, where, "operation dispatch names Python functions by dotted path: Python packs")
        as_ = t.get("registered_as")
        if not isinstance(as_, str) or not as_:
            raise _fail(origin, f"{where}.registered_as", "names the id the handlers are registered as")
        keys = _strings(origin, f"{where}.controller_keys", t.get("controller_keys", []))
        if not all(k.startswith("x-") for k in keys):
            raise _fail(origin, f"{where}.controller_keys", "are OpenAPI specification extensions (x-...)")
        pack.operation_dispatch.append((tuple(keys), as_))

    for i, t in enumerate(data.get("identity", [])):
        where = f"[[identity]] #{i + 1}"
        _check_keys(origin, where, t, {"proxies", "description", "references"})
        if language != "python":
            raise _fail(origin, where, "identity proxies are for Python packs (module-level objects)")
        pack.identity_proxies += _strings(origin, f"{where}.proxies", t.get("proxies", []), allow_empty=False)

    for i, t in enumerate(data.get("wrapper", [])):
        where = f"[[wrapper]] #{i + 1}"
        _check_keys(origin, where, t, {"call", "description", "references"})
        if language not in ("python", "javascript"):
            raise _fail(origin, where, "wrappers are for Python and JavaScript packs (a handler handed through a "
                                       "call that returns it wrapped)")
        pack.wrappers += _strings(origin, f"{where}.call", t.get("call", []), allow_empty=False)

    # An authorization gate: a decorator / annotation / attribute whose presence on a handler (or
    # its class) means the framework authenticates or authorizes the caller before the body runs
    # (`login_required`, `@PreAuthorize`, `[Authorize]`). A handler carrying one is gated; one that
    # reaches a resource operation with no gate and no identity is a missing-authorization finding.
    # What makes a read-then-write safe against a concurrent request (the hunt's `atomic_write`
    # check, frame/sil/concurrency.py): a row lock taken before the write (`lock`), a write the
    # database computes itself (`atomic`: `F("n") + 1`, `increment`), or an optimistic version
    # check (`version`). A transaction alone is not one. `read` names the calls that read stored
    # rows (for this check only; never a taint sink).
    for i, t in enumerate(data.get("concurrency", [])):
        where = f"[[concurrency]] #{i + 1}"
        _check_keys(origin, where, t, {"call", "kind", "keys", "self_reference", "filter", "update",
                                       "statement", "tracked", "description", "references"})
        calls = _strings(origin, f"{where}.call", t.get("call", []), allow_empty=False)
        kind = t.get("kind")
        if kind not in ("lock", "atomic", "version", "read", "write"):
            raise _fail(origin, where, "kind must be lock, atomic, version, read or write")
        self_ref = t.get("self_reference", False)
        if not isinstance(self_ref, bool):
            raise _fail(origin, where, "self_reference must be true or false")
        # `keys`: the call is one only when an object / dict literal in its arguments holds one of
        # these keys (`$inc`, Prisma's `decrement`, Sequelize's `lock`): an operator written as data
        keys = _strings(origin, f"{where}.keys", t.get("keys", []), allow_empty=True)
        # `self_reference`: only when a keyword argument's value reads the column it names
        # (`values(balance=Wallet.balance - amt)`); `write`: a call that writes stored rows for
        # this check only (a unit of work's `commit`), never a taint sink or a resource marker
        entry: Dict[str, Any] = {"call": calls, "kind": kind}
        if keys:
            entry["keys"] = keys
        if self_ref:
            entry["self_reference"] = True
        # `filter` / `update`: where the write states its condition and its new values (an argument
        # position "1", a top-level key of an object argument "where", or a chained call's method
        # ".set"); a field in both makes the write a compare-and-set the database re-checks
        for sel in ("filter", "update"):
            values = _strings(origin, f"{where}.{sel}", t.get(sel, []), allow_empty=True)
            if values:
                entry[sel] = values
        # `statement`: the call's first argument is SQL text, read for what it guarantees (a raw
        # query that is not a taint sink, such as Prisma's tagged `$queryRaw`)
        if t.get("statement", False) is not False:
            if t["statement"] is not True:
                raise _fail(origin, where, "statement must be true or false")
            entry["statement"] = True
        if bool(entry.get("filter")) != bool(entry.get("update")):
            raise _fail(origin, where, "filter and update go together")
        # `tracked`: a `write` that saves the changes the session tracks on the entities it loaded
        # (EF Core's `SaveChanges()`, a unit of work's `commit` / `flush`): a field assigned on such
        # an entity before it is a write at the assignment
        if t.get("tracked", False) is not False:
            if t["tracked"] is not True or kind != "write":
                raise _fail(origin, where, "tracked must be true, on a write entry")
            entry["tracked"] = True
        pack.concurrency.append(entry)

    # What limits how often one caller can send a guess (the hunt's `attempt_limit` check,
    # frame/sil/attempt_limits.py): a decorator / annotation / attribute on the handler or its
    # class (`decorator`), a value handed in the handler's own route registration (`middleware`:
    # `app.post("/login", limiter, h)`; the same value registered anywhere else may cover every
    # route, so it counts as `global`), a call in the handler or a function it calls that spends
    # an attempt (`call`), configuration that installs a limiter for the whole application
    # (`global`, also matched against settings lists and string constants), a decorator that
    # turns the limiter off for one handler (`exempt`), and a class attribute whose value decides
    # (`attribute`: DRF's `throttle_classes`, read by name only). `call` matches callee ids, `name`
    # the last part of a call as written (C# extension methods, whose receiver has no type).
    # `state` names stores that keep data across requests outside the database (a cache, Redis),
    # where an application may count attempts itself. A `call` entry may hold only for one
    # argument's literal value (`when_arg = {position = 3, name = "lockoutOnFailure", value = true}`:
    # ASP.NET Identity's sign-in counts a failure only when asked); `position` counts the
    # positional arguments from 0, `name` is the named / keyword argument.
    for i, t in enumerate(data.get("rate_limit", [])):
        where = f"[[rate_limit]] #{i + 1}"
        _check_keys(origin, where, t, {"call", "name", "kind", "when_arg", "description", "references"})
        calls = _strings(origin, f"{where}.call", t.get("call", []), allow_empty=True)
        names = _strings(origin, f"{where}.name", t.get("name", []), allow_empty=True)
        if not calls and not names:
            raise _fail(origin, where, "needs `call` or `name`")
        kind = t.get("kind")
        if kind not in ("decorator", "middleware", "call", "global", "exempt", "attribute", "state"):
            raise _fail(origin, where, "kind must be decorator, middleware, call, global, exempt, attribute "
                                       "or state")
        entry = {"call": calls, "name": names, "kind": kind}
        if "when_arg" in t:
            w = t["when_arg"]
            if kind != "call" or not isinstance(w, dict):
                raise _fail(origin, where, "when_arg must be a table, on a call entry")
            _check_keys(origin, f"{where}.when_arg", w, {"position", "name", "value"})
            pos, wname = w.get("position"), w.get("name")
            if pos is not None and (not isinstance(pos, int) or isinstance(pos, bool) or pos < 0):
                raise _fail(origin, where, "when_arg.position must be a non-negative integer")
            if wname is not None and not (isinstance(wname, str) and wname):
                raise _fail(origin, where, "when_arg.name must be a string")
            if pos is None and wname is None:
                raise _fail(origin, where, "when_arg needs `position` or `name`")
            if not isinstance(w.get("value"), (bool, int, str)):
                raise _fail(origin, where, "when_arg.value must be a boolean, number or string")
            entry["when_arg"] = {"position": pos, "name": wname, "value": w["value"]}
        pack.rate_limits.append(entry)

    # A rule of the application the engine checks on every scan (frame/sil/invariants.py; a hunt
    # writes these with --save-invariants): `bound` holds a stored field within `min` / `max`
    # wherever a client-chosen value is written to it, `guarded` requires every path to a write
    # of `field` (only of the literal `value`, when given) or a call matching `call` to pass a
    # condition matching `guarded_by`. `model` limits it to that class's field, `function` to
    # those functions.
    seen_invariants: set = set()
    for i, t in enumerate(data.get("invariant", [])):
        where = f"[[invariant]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "kind", "field", "model", "min", "max", "value", "call",
                                       "guarded_by", "function", "cwe", "severity", "description",
                                       "references", "operation", "subject", "when", "establish", "free"})
        from frame.sil.invariants import (DEFAULT_CWE, KINDS, C_LANGUAGES,
                                          LANGUAGES as INVARIANT_LANGUAGES)
        if language not in INVARIANT_LANGUAGES:
            raise _fail(origin, where, f"invariants are checked for {', '.join(INVARIANT_LANGUAGES)} packs")
        iid = t.get("id")
        if not isinstance(iid, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", iid):
            raise _fail(origin, where, "id must be a name (letters, digits, '.', '_', '-')")
        if iid in seen_invariants:
            raise _fail(origin, where, f"id {iid!r} is used twice")
        seen_invariants.add(iid)
        kind = t.get("kind")
        if kind not in KINDS:
            raise _fail(origin, where, f"kind must be one of {', '.join(KINDS)}")
        # `requires` is the C/C++ data invariant; `bound` / `guarded` are the value-fact
        # checks for the OO languages. Keep them to their own languages.
        if language in C_LANGUAGES and kind != "requires":
            raise _fail(origin, where, "a c / cpp invariant must be a `requires` rule")
        if language not in C_LANGUAGES and kind == "requires":
            raise _fail(origin, where, "`requires` invariants are for c / cpp packs")
        entry: Dict[str, Any] = {"id": iid, "kind": kind}
        if kind == "requires":
            _invariant_requires(origin, where, t, entry)
            cwe = t.get("cwe", DEFAULT_CWE[kind])
            if not isinstance(cwe, str) or not re.fullmatch(r"CWE-\d+", cwe):
                raise _fail(origin, where, "cwe must look like CWE-415")
            entry["cwe"] = cwe
            entry["function"] = _strings(origin, f"{where}.function", t.get("function", []), allow_empty=True)
            if "description" in t:
                if not isinstance(t["description"], str) or not t["description"].strip():
                    raise _fail(origin, where, "description must be a non-empty string")
                entry["description"] = t["description"].strip()
            sev = t.get("severity", "medium")
            if sev not in POLICY_SEVERITIES:
                raise _fail(origin, where, f"severity must be one of {', '.join(POLICY_SEVERITIES)}")
            entry["severity"] = sev
            pack.invariants.append(entry)
            continue
        for key in ("operation", "subject", "when", "establish", "free"):
            if key in t:
                raise _fail(origin, where, f"{key} is for `requires` invariants")
        for key in ("field", "model", "guarded_by", "description"):
            if key in t:
                if not isinstance(t[key], str) or not t[key].strip():
                    raise _fail(origin, where, f"{key} must be a non-empty string")
                entry[key] = t[key].strip()
        for key in ("field", "model"):
            if key in entry and not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", entry[key]):
                raise _fail(origin, where, f"{key} must be a name as the code writes it")
        if "guarded_by" in entry:
            try:
                re.compile(entry["guarded_by"])
            except re.error as exc:
                raise _fail(origin, where, f"guarded_by is not a valid pattern: {exc}")
        entry["call"] = _strings(origin, f"{where}.call", t.get("call", []), allow_empty=True)
        entry["function"] = _strings(origin, f"{where}.function", t.get("function", []), allow_empty=True)
        for key in ("min", "max"):
            if key in t:
                v = t[key]
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise _fail(origin, where, f"{key} must be a number")
                entry[key] = v
        if "value" in t:
            if not isinstance(t["value"], (str, int, bool)) or isinstance(t["value"], float):
                raise _fail(origin, where, "value must be a string, integer or boolean literal")
            entry["value"] = t["value"]
        if kind == "bound":
            if "field" not in entry:
                raise _fail(origin, where, "a bound needs `field`")
            if "min" not in entry and "max" not in entry:
                raise _fail(origin, where, "a bound needs `min` or `max`")
            if "min" in entry and "max" in entry and entry["min"] > entry["max"]:
                raise _fail(origin, where, "min is above max")
            for key in ("guarded_by", "value"):
                if key in entry:
                    raise _fail(origin, where, f"{key} is for guarded invariants")
            if entry["call"]:
                raise _fail(origin, where, "call is for guarded invariants")
        else:
            if "guarded_by" not in entry:
                raise _fail(origin, where, "a guarded invariant needs `guarded_by`")
            if bool(entry.get("field")) == bool(entry["call"]):
                raise _fail(origin, where, "a guarded invariant names `field` or `call` (one of them)")
            if "value" in entry and not entry.get("field"):
                raise _fail(origin, where, "value goes with field")
            for key in ("min", "max"):
                if key in entry:
                    raise _fail(origin, where, f"{key} is for bound invariants")
        cwe = t.get("cwe", DEFAULT_CWE[kind])
        if not isinstance(cwe, str) or not re.fullmatch(r"CWE-\d+", cwe):
            raise _fail(origin, where, "cwe must look like CWE-1284")
        entry["cwe"] = cwe
        sev = t.get("severity", "medium")
        if sev not in POLICY_SEVERITIES:
            raise _fail(origin, where, f"severity must be one of {', '.join(POLICY_SEVERITIES)}")
        entry["severity"] = sev
        pack.invariants.append(entry)

    for i, t in enumerate(data.get("auth_gate", [])):
        where = f"[[auth_gate]] #{i + 1}"
        _check_keys(origin, where, t, {"decorator", "description", "references"})
        pack.auth_gates += _strings(origin, f"{where}.decorator", t.get("decorator", []), allow_empty=False)

    for i, t in enumerate(data.get("deferred_call", [])):
        where = f"[[deferred_call]] #{i + 1}"
        _check_keys(origin, where, t, _DEFERRED_KEYS)
        if language != "python":
            raise _fail(origin, where, "deferred calls are for Python packs")
        if pack.has_detect:
            raise _fail(origin, where, "deferred calls apply to every file (the caller imports only the task "
                                       "module): use a pack without detect")
        if not t.get("methods"):
            raise _fail(origin, where, "needs methods")
        pack.deferred_calls.append(DeferredCall(id=str(t.get("id", f"{name}-deferred-{i + 1}")),
                                                methods=_strings(origin, f"{where}.methods", t["methods"]),
                                                description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("registration", [])):
        where = f"[[registration]] #{i + 1}"
        _check_keys(origin, where, t, _REGISTRATION_KEYS)
        if language != "javascript":
            raise _fail(origin, where, "registrations are for JavaScript packs")
        for key in ("call", "registered_as"):
            if not t.get(key):
                raise _fail(origin, where, f"needs {key}")
        ints = {}
        for key, default in (("arg", 0), ("depth", 0), ("server_arg", None), ("context_param", 0)):
            v = t.get(key, default)
            if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
                raise _fail(origin, f"{where}.{key}", "must be a position or a count (0 or more)")
            ints[key] = v
        if ("context_param" in t or "server_arg" in t) and not t.get("context_of"):
            raise _fail(origin, where, "server_arg and context_param go with context_of")
        if t.get("context_of") and ints["depth"] != 0:
            raise _fail(origin, where, "a context function is the value itself: depth = 0")
        pack.registrations.append(Registration(
            id=str(t.get("id", f"{name}-registration-{i + 1}")), call=_strings(origin, f"{where}.call", t["call"]),
            registered_as=str(t["registered_as"]), arg=ints["arg"], option=str(t.get("option", "")),
            depth=ints["depth"], leaf_keys=_strings(origin, f"{where}.leaf_keys", t.get("leaf_keys", [])),
            server_arg=ints["server_arg"], context_of=str(t.get("context_of", "")),
            context_param=ints["context_param"], description=str(t.get("description", ""))))

    for i, t in enumerate(data.get("fluent", [])):
        where = f"[[fluent]] #{i + 1}"
        _check_keys(origin, where, t, _FLUENT_KEYS)
        if language != "javascript":
            raise _fail(origin, where, "fluent entries are for JavaScript packs")
        if pack.has_detect:
            raise _fail(origin, where, "fluent entries apply to every file (the object is often a parameter "
                                       "of a file that imports nothing): use a pack without detect")
        if "methods" not in t:
            raise _fail(origin, where, "needs methods")
        fl = Fluent(id=str(t.get("id", f"{name}-fluent-{i + 1}")),
                    methods=_strings(origin, f"{where}.methods", t["methods"]),
                    roots=_strings(origin, f"{where}.roots", t.get("roots", [])),
                    name=str(t.get("name", "")),
                    content_type=_strings(origin, f"{where}.content_type", t.get("content_type", [])),
                    content_type_header=_strings(origin, f"{where}.content_type_header",
                                                 t.get("content_type_header", [])),
                    description=str(t.get("description", "")))
        if not fl.methods:
            raise _fail(origin, where, "methods must not be empty")
        if bool(fl.roots) != bool(fl.name):
            raise _fail(origin, where, "roots and name go together")
        pack.fluents.append(fl)

    for i, t in enumerate(data.get("tool_registration", [])):
        where = f"[[tool_registration]] #{i + 1}"
        if language not in _TOOL_KEYS:
            raise _fail(origin, where, f"tool registrations are for {sorted(_TOOL_KEYS)} packs")
        _check_keys(origin, where, t, _TOOL_KEYS[language])

        def _opt_position(key, t=t, where=where, low=0):
            if key not in t:
                return None
            v = t[key]
            if not isinstance(v, int) or isinstance(v, bool) or v < low:
                raise _fail(origin, f"{where}.{key}", "must be an argument position (0-based"
                                                      + (", -1 for the last)" if low < 0 else ")"))
            return v

        def _flag(key, t=t, where=where):
            if not isinstance(t.get(key, False), bool):
                raise _fail(origin, f"{where}.{key}", "is true or false")
            return t.get(key, False)
        reg = ToolRegistration(
            id=str(t.get("id", f"{name}-tool-{i + 1}")), entrypoint=str(t.get("entrypoint", "")),
            decorator=_strings(origin, f"{where}.decorator", t.get("decorator", [])),
            call=_strings(origin, f"{where}.call", t.get("call", [])),
            name_kwarg=str(t.get("name_kwarg", "")),
            text_kwargs=_strings(origin, f"{where}.text_kwargs", t.get("text_kwargs", [])),
            when_kwargs=_strings(origin, f"{where}.when_kwargs", t.get("when_kwargs", [])),
            docstring=_flag("docstring"), signature=_flag("signature"),
            method=_strings(origin, f"{where}.method", t.get("method", [])),
            name_arg=_opt_position("name_arg"), description_arg=_opt_position("description_arg"),
            config_arg=_opt_position("config_arg"), name_field=str(t.get("name_field", "")),
            text_fields=_strings(origin, f"{where}.text_fields", t.get("text_fields", [])),
            handler_arg=_opt_position("handler_arg", low=-1), handler_field=str(t.get("handler_field", "")),
            description=str(t.get("description", "")))
        if language == "python" and bool(reg.decorator) == bool(reg.call):
            raise _fail(origin, where, "needs exactly one of decorator or call")
        if language == "python" and reg.call and not reg.when_kwargs:
            raise _fail(origin, where, "a call form needs when_kwargs (the keywords that make it a tool)")
        if language == "python" and reg.call and (reg.docstring or reg.signature):
            raise _fail(origin, where, "docstring and signature are for the decorator form")
        if language == "javascript":
            if not reg.method:
                raise _fail(origin, where, "needs method")
            if reg.name_arg is None and not reg.name_field:
                raise _fail(origin, where, "needs name_arg or name_field")
            if reg.name_field and reg.config_arg is None:
                raise _fail(origin, where, "name_field needs config_arg")
            if reg.handler_arg is None and not reg.handler_field:
                raise _fail(origin, where, "needs handler_arg or handler_field")
            if reg.handler_field and reg.config_arg is None:
                raise _fail(origin, where, "handler_field needs config_arg")
            if reg.text_fields and reg.config_arg is None:
                raise _fail(origin, where, "text_fields needs config_arg")
        if reg.entrypoint and reg.entrypoint not in {e.id for e in pack.entrypoints}:
            raise _fail(origin, f"{where}.entrypoint", f"names no entry point of this pack ({reg.entrypoint})")
        pack.tool_registrations.append(reg)

    for i, t in enumerate(data.get("callback_param", [])):
        where = f"[[callback_param]] #{i + 1}"
        _check_keys(origin, where, t, {"id", "registered_via", "position", "origin", "event", "description"})
        if language not in ("javascript", "typescript"):
            raise _fail(origin, where, "callback parameters are for JavaScript packs")
        pos = t.get("position")
        if not isinstance(pos, int) or isinstance(pos, bool) or pos < 0:
            raise _fail(origin, f"{where}.position", "must be a parameter position (0-based)")
        if not isinstance(t.get("origin"), str) or not t["origin"]:
            raise _fail(origin, f"{where}.origin", "needs the value's id (`socket.io.Socket`)")
        cb = CallbackParam(id=str(t.get("id", f"{name}-callback-{i + 1}")),
                           registered_via=_strings(origin, f"{where}.registered_via", t.get("registered_via", []),
                                                   allow_empty=False),
                           position=pos, origin=t["origin"],
                           event=_strings(origin, f"{where}.event", t.get("event", [])),
                           description=str(t.get("description", "")))
        pack.callback_params.append(cb)

    code_tables = [t for t in _TOP_KEYS - {"pack", "policy", "define"} if data.get(t)]
    if language in IAC_LANGUAGES and code_tables:
        raise _fail(origin, f"[[{sorted(code_tables)[0]}]]", f"a {language} pack holds only [[policy]] entries")
    if language not in IAC_LANGUAGES and data.get("policy"):
        raise _fail(origin, "[[policy]]", f"policies are for infrastructure packs ({list(IAC_LANGUAGES)})")
    from frame.iac.policy import PolicyError, inline, parse as parse_policy
    if language not in IAC_LANGUAGES and data.get("define"):
        raise _fail(origin, "[[define]]", f"defines are for infrastructure packs ({list(IAC_LANGUAGES)})")
    defines: Dict[str, Any] = {}
    for i, t in enumerate(data.get("define", [])):
        where = f"[[define]] #{i + 1}"
        _check_keys(origin, where, t, _DEFINE_KEYS)
        name, params, body = t.get("name"), t.get("params", []), t.get("body")
        if not isinstance(name, str) or not name.isidentifier() or name in defines:
            raise _fail(origin, f"{where}.name", "a new identifier is required")
        params = _strings(origin, f"{where}.params", params)
        if not isinstance(body, str):
            raise _fail(origin, f"{where}.body", "required (a policy expression)")
        try:
            defines[name] = (params, parse_policy(body))
        except PolicyError as e:
            raise _fail(origin, f"{where}.body ({name})", str(e)) from None
    seen = set()
    for i, t in enumerate(data.get("policy", [])):
        where = f"[[policy]] #{i + 1}"
        _check_keys(origin, where, t, _POLICY_KEYS)
        for key in ("id", "title", "severity", "cwe", "when"):
            if not isinstance(t.get(key), str) or not t[key].strip():
                raise _fail(origin, f"{where}.{key}", "required (a string)")
        if t["id"] in seen:
            raise _fail(origin, f"{where}.id", f"{t['id']!r} listed twice")
        seen.add(t["id"])
        if t["severity"] not in POLICY_SEVERITIES:
            raise _fail(origin, f"{where}.severity", f"must be one of {list(POLICY_SEVERITIES)}")
        cwe = t["cwe"]
        if not (cwe.startswith("CWE-") and cwe[4:].isdigit()):
            raise _fail(origin, f"{where}.cwe", "must be CWE-<number>")
        try:
            expr = inline(parse_policy(t["when"]), defines)
        except PolicyError as e:
            raise _fail(origin, f"{where}.when ({t['id']})", str(e)) from None
        from frame.iac.formats import view_names
        from frame.iac.policy import roots
        unknown = roots(expr) - view_names(language)
        if unknown:
            raise _fail(origin, f"{where}.when ({t['id']})",
                        f"unknown name(s) {sorted(unknown)}; a {language} resource has {sorted(view_names(language))}")
        pack.policies.append(Policy(
            id=t["id"], title=t["title"], severity=t["severity"], cwe=cwe, when=t["when"], expr=expr,
            resources=_strings(origin, f"{where}.resources", t.get("resources", [])),
            overrides=_strings(origin, f"{where}.overrides", t.get("overrides", [])),
            tags=_strings(origin, f"{where}.tags", t.get("tags", [])),
            references=_strings(origin, f"{where}.references", t.get("references", [])),
            description=str(t.get("description", ""))))
    return pack
