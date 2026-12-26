"""One simple code tree for JavaScript, TypeScript and PHP.

Each language has its own grammar, but the analyzer only needs to know a few
things: values, calls, assignments, conditions. The readers (`js_reader.py`,
`php_reader.py`) translate real code into the small set of nodes below, and
`flow.py` follows data through them. A new language needs only a new reader and
a table of its dangerous functions.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..collector import SourceFile


@dataclass(slots=True)
class Name:
    id: str
    line: int


@dataclass(slots=True)
class Const:
    value: object                 # text, number, True/False or None
    line: int
    kind: str = ""                # "regex" for /pattern/


@dataclass(slots=True)
class Join:
    """Text put together from parts: `a ${b}`, a + b, "a $b"."""

    parts: list
    line: int


@dataclass(slots=True)
class Member:
    obj: object
    name: str
    line: int
    static: bool = False


@dataclass(slots=True)
class Index:
    obj: object
    key: object
    line: int


@dataclass(slots=True)
class Call:
    func: object
    args: list
    line: int
    new: bool = False
    end: int = 0


@dataclass(slots=True)
class Tagged:
    """sql`... ${value}`"""

    tag: object
    parts: list
    line: int


@dataclass(slots=True)
class Obj:
    items: list                   # (key or None for a spread, value)
    line: int


@dataclass(slots=True)
class Arr:
    items: list
    line: int


@dataclass(slots=True)
class Logic:
    op: str                       # "and", "or" (also ??)
    left: object
    right: object
    line: int


@dataclass(slots=True)
class Choice:
    """test ? yes : no"""

    test: object
    yes: object
    no: object
    line: int


@dataclass(slots=True)
class Compare:
    op: str
    left: object
    right: object
    line: int


@dataclass(slots=True)
class Not:
    value: object
    line: int


@dataclass(slots=True)
class Assign:
    target: object
    value: object
    op: str                       # "=" or "+=" or another
    line: int


@dataclass(slots=True)
class Jsx:
    tag: str
    attrs: list                   # (name, value, line)
    children: list
    line: int


@dataclass(slots=True)
class Group:
    """Something whose value does not matter, but whose parts must still be read."""

    items: list
    line: int
    number: bool = False


@dataclass(slots=True)
class Param:
    target: object
    name: str
    line: int
    default: object = None
    type: str = ""
    marks: list = field(default_factory=list)       # decorators: [(name, first text argument)]


@dataclass(slots=True)
class Fn:
    name: str
    params: list
    body: list
    line: int
    end: int
    marks: set = field(default_factory=set)         # "use server", "exported", "method" ...
    owner: str = ""                                 # class name
    uid: str = ""
    number: int = 0


# --- Targets of an assignment -------------------------------------------------------
@dataclass(slots=True)
class ObjPat:
    items: list                   # (key, target, default)
    rest: object
    line: int


@dataclass(slots=True)
class ArrPat:
    items: list
    line: int


# --- Statements -----------------------------------------------------------------------
@dataclass(slots=True)
class Let:
    target: object
    value: object
    line: int


@dataclass(slots=True)
class If:
    test: object
    yes: list
    no: list
    line: int


@dataclass(slots=True)
class Loop:
    target: object
    items: object
    test: object
    body: list
    line: int
    key: object = None


@dataclass(slots=True)
class Try:
    body: list
    name: object
    handler: list
    final: list
    line: int
    caught: bool = True


@dataclass(slots=True)
class Return:
    value: object
    line: int


@dataclass(slots=True)
class Throw:
    value: object
    line: int


@dataclass(slots=True)
class Jump:
    line: int


@dataclass(slots=True)
class Switch:
    subject: object
    cases: list                   # (value or None for default, body)
    line: int


@dataclass(slots=True)
class FnDef:
    fn: Fn
    line: int


@dataclass(slots=True)
class ClassDef:
    name: str
    base: str
    methods: list
    fields: list                  # (name, type, value, line)
    line: int
    end: int = 0


@dataclass(slots=True)
class Block:
    body: list
    line: int


@dataclass
class Module:
    source: SourceFile
    body: list = field(default_factory=list)
    imports: dict = field(default_factory=dict)      # local name -> (module, name in that module)
    exports: dict = field(default_factory=dict)      # exported name -> local name
    stars: list = field(default_factory=list)        # export * from "..."
    marks: set = field(default_factory=set)          # "use client", "use server"
    functions: list = field(default_factory=list)
    classes: list = field(default_factory=list)
    broken: bool = False

    @property
    def rel(self) -> str:
        return self.source.rel


def dotted(node) -> str:
    """`a.b.c` as text, or "" when the expression is not a plain chain of names."""
    parts = []
    while isinstance(node, Member):
        parts.append(node.name)
        node = node.obj
    if not isinstance(node, Name):
        return ""
    parts.append(node.id)
    return ".".join(reversed(parts))


def walk(node):
    """Every node inside `node`, itself included."""
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, (list, tuple)):
            stack.extend(item)
        elif hasattr(item, "__slots__") and hasattr(item, "line"):
            yield item
            stack.extend(getattr(item, name) for name in item.__slots__ if name not in ("line", "marks"))


# --- Broken syntax -----------------------------------------------------------------------------
SURPRISES = (AttributeError, IndexError, KeyError, TypeError, ValueError)        # what happens when a part of the code is missing


class Careful:
    """The base of both readers. In broken code, a loop can have three names or none. One strange line must not stop the scan of
    the whole project, so its parts are read one by one instead. The user is told that the file could be read only in part."""

    surprises = 0

    def surprised(self) -> bool:
        """May the parts be read again? Not after many surprises, because every level of the code would double the work."""
        self.m.broken = True
        self.surprises += 1
        return self.surprises <= 200
