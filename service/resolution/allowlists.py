"""Allowlists for the patch policy in patch_validator.py (data only; NOT a security boundary)."""

# Dotted names a corrected function may use even if the original file never does. Everything else
# rooted at an imported name must appear verbatim (after alias resolution) in the original file.
SAFE_DOTTED: frozenset = frozenset(
    {
        "json.dumps", "json.loads", "json.JSONDecodeError",
        "logging.getLogger",
        "operator.itemgetter", "operator.attrgetter", "operator.methodcaller",  # arguments are restricted
        "uuid.uuid4", "uuid.UUID",
        "time.time", "time.monotonic", "time.perf_counter",
    }
)
# `<module>.<public attr>[.<public attr>...]` is safe for these stdlib modules as long as no step is
# private or lands on a module object (so `typing.sys` and `re.enum` are refused).
SAFE_DOTTED_MODULES: frozenset = frozenset(
    {"math", "cmath", "datetime", "re", "typing", "decimal", "fractions", "string", "statistics",
     "collections", "itertools"}
)
# Attribute names allowed on values whose type is unknown statically (locals, call results, literals),
# in addition to every attribute name the original file already uses.
SAFE_METHODS: frozenset = frozenset(
    {
        # str / bytes
        "capitalize", "casefold", "center", "count", "decode", "encode", "endswith", "expandtabs",
        "find", "format", "index", "isalnum", "isalpha", "isascii", "isdecimal", "isdigit",
        "isidentifier", "islower", "isnumeric", "isspace", "istitle", "isupper", "join", "ljust",
        "lower", "lstrip", "partition", "removeprefix", "removesuffix", "replace", "rfind", "rindex",
        "rjust", "rpartition", "rsplit", "rstrip", "split", "splitlines", "startswith", "strip",
        "swapcase", "title", "upper", "zfill",
        # list / dict / set
        "append", "clear", "copy", "extend", "insert", "pop", "remove", "reverse", "sort", "get",
        "items", "keys", "values", "setdefault", "update", "popitem", "add", "discard", "union",
        "intersection", "difference", "symmetric_difference", "issubset", "issuperset", "isdisjoint",
        # numbers / Decimal
        "real", "imag", "conjugate", "bit_length", "is_integer", "as_integer_ratio", "numerator",
        "denominator", "quantize", "normalize", "to_integral_value",
        # datetime
        "year", "month", "day", "hour", "minute", "second", "microsecond", "tzinfo", "date", "time",
        "isoformat", "strftime", "timestamp", "astimezone", "weekday", "isoweekday", "utcoffset",
        "total_seconds", "days", "seconds",
        # re.Match / re.Pattern
        "group", "groups", "groupdict", "start", "end", "span", "match", "fullmatch", "search",
        "findall", "finditer", "sub", "subn",
        # logger methods
        "debug", "info", "warning", "error", "exception", "critical",
        # HTTP responses (httpx / requests / starlette)
        "status_code", "json", "text", "content", "headers", "raise_for_status",
    }
)
