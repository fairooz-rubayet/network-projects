"""A small Wireshark-flavoured display-filter language.

Grammar (precedence: not > and > or)::

    expr     := or_expr
    or_expr  := and_expr ("or" and_expr)*
    and_expr := unary ("and" unary)*
    unary    := "not" unary | "(" expr ")" | primitive
    primitive:= "tcp" | "udp" | "icmp" | "ip" | "arp" | "dns" | "http"
              | "port" N | "src port" N | "dst port" N
              | "host" IP | "src host" IP | "dst host" IP
              | "net" CIDR | "src net" CIDR | "dst net" CIDR

Predicates operate on parsed :class:`~netscope.parsers.Packet`
objects (with ``app`` already classified).  Anything else raises
``ValueError`` with the offending token position.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Callable, List

from .parsers import Packet

Predicate = Callable[[Packet], bool]

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


class _Parser:
    def __init__(self, tokens: List[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def _peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self):
        tok = self._peek()
        self.pos += 1
        return tok

    def _expect(self, what: str) -> str:
        tok = self._next()
        if tok is None:
            raise ValueError("expected %s but reached end of filter" % what)
        return tok

    def parse(self) -> Predicate:
        pred = self._parse_or()
        leftover = self._peek()
        if leftover is not None:
            raise ValueError("unexpected token %r at position %d" % (leftover, self.pos))
        return pred

    def _parse_or(self) -> Predicate:
        left = self._parse_and()
        while self._peek() == "or":
            self._next()
            right = self._parse_and()
            left = (lambda l, r: lambda p: l(p) or r(p))(left, right)
        return left

    def _parse_and(self) -> Predicate:
        left = self._parse_unary()
        while self._peek() == "and":
            self._next()
            right = self._parse_unary()
            left = (lambda l, r: lambda p: l(p) and r(p))(left, right)
        return left

    def _parse_unary(self) -> Predicate:
        tok = self._peek()
        if tok is None:
            raise ValueError("unexpected end of filter expression")
        if tok == "not":
            self._next()
            inner = self._parse_unary()
            return lambda p: not inner(p)
        if tok == "(":
            self._next()
            pred = self._parse_or()
            closing = self._next()
            if closing != ")":
                raise ValueError("expected ')' but found %r" % closing)
            return pred
        return self._parse_primitive()

    def _parse_primitive(self) -> Predicate:
        tok = self._next()
        low = tok.lower()
        if low == "tcp":
            return lambda p: p.transport == "TCP"
        if low == "udp":
            return lambda p: p.transport == "UDP"
        if low == "icmp":
            return lambda p: p.transport in ("ICMP", "ICMPv6")
        if low == "ip":
            return lambda p: p.ip_version is not None
        if low == "arp":
            return lambda p: p.ethertype == 0x0806
        if low == "dns":
            return lambda p: p.app == "DNS"
        if low == "http":
            return lambda p: p.app == "HTTP"
        if low in ("port", "src", "dst", "host", "net"):
            side = None
            if low in ("src", "dst"):
                side = low
                kind = self._expect("'port', 'host' or 'net' after %r" % low).lower()
            else:
                kind = low
            arg = self._expect("a value after %r" % tok)
            return self._value_predicate(side, kind, arg)
        raise ValueError("unknown filter token %r at position %d" % (tok, self.pos))

    def _value_predicate(self, side, kind, arg) -> Predicate:
        if kind == "port":
            try:
                num = int(arg)
            except ValueError:
                raise ValueError("invalid port %r" % arg)
            if not (0 <= num <= 65535):
                raise ValueError("port %d out of range" % num)
            if side == "src":
                return lambda p: p.sport == num
            if side == "dst":
                return lambda p: p.dport == num
            return lambda p: p.sport == num or p.dport == num
        if kind == "host":
            try:
                ipaddress.ip_address(arg)
            except ValueError:
                raise ValueError("invalid host address %r" % arg)
            if side == "src":
                return lambda p: p.src_ip == arg
            if side == "dst":
                return lambda p: p.dst_ip == arg
            return lambda p: p.src_ip == arg or p.dst_ip == arg
        if kind == "net":
            try:
                network = ipaddress.ip_network(arg, strict=False)
            except ValueError:
                raise ValueError("invalid network %r" % arg)

            def inside(ip):
                if ip is None:
                    return False
                try:
                    return ipaddress.ip_address(ip) in network
                except ValueError:
                    return False

            if side == "src":
                return lambda p: inside(p.src_ip)
            if side == "dst":
                return lambda p: inside(p.dst_ip)
            return lambda p: inside(p.src_ip) or inside(p.dst_ip)
        raise ValueError("expected 'port', 'host' or 'net', got %r" % kind)


def compile_filter(expr):
    """Compile a filter expression to a packet predicate.

    ``None`` or an empty string matches every packet.
    """
    if expr is None or not str(expr).strip():
        return lambda p: True
    tokens = [t if t in ("(", ")") else t for t in _TOKEN_RE.findall(str(expr))]
    # keywords are case-insensitive; normalise operator tokens only
    tokens = [t.lower() if t.lower() in ("and", "or", "not") else t for t in tokens]
    return _Parser(tokens).parse()
