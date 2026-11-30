"""Cây chỉ mục rule để lọc candidate trước khi chạy rule matcher.

Cây chia theo các trường có trên mọi packet đã chuẩn hóa:

    protocol -> destination_port -> destination_ip -> source_ip

Mỗi tầng có bucket riêng cho rule ``any``/range. Sau khi đi qua cây, danh
sách thu được vẫn là candidate superset; ``RuleMatchingEngine`` kiểm tra lại
đầy đủ IP, port, hướng, flags, dsize, flow và content.

Mục tiêu của lớp này chỉ là giảm số rule phải đưa vào matcher, không thay thế
matcher và không làm thay đổi kết quả phát hiện.
"""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network, ip_address
from typing import Sequence

from .rules import InternalRule


class _PrefixTrieNode:
    __slots__ = ("children", "items")

    def __init__(self) -> None:
        self.children: list[_PrefixTrieNode | None] = [None, None]
        self.items: list[object] = []


class _PrefixTrie:
    """Trie IPv4 cho rule có IP cụ thể hoặc CIDR."""

    def __init__(self) -> None:
        self._root = _PrefixTrieNode()

    def insert(self, network: IPv4Network, item: object) -> None:
        node = self._root
        value = int(network.network_address)
        for shift in range(31, 31 - network.prefixlen, -1):
            bit = (value >> shift) & 1
            child = node.children[bit]
            if child is None:
                child = _PrefixTrieNode()
                node.children[bit] = child
            node = child
        node.items.append(item)

    def lookup(self, address: IPv4Address) -> list[object]:
        node = self._root
        found = list(node.items)
        value = int(address)
        for shift in range(31, -1, -1):
            bit = (value >> shift) & 1
            child = node.children[bit]
            if child is None:
                break
            node = child
            found.extend(node.items)
        return found


class _SourceIndex:
    """Bucket theo source IP: rule any + trie CIDR cụ thể."""

    def __init__(self) -> None:
        self._any_rules: list[int] = []
        self._specific = _PrefixTrie()

    def add(self, rule_index: int, rule: InternalRule) -> None:
        if rule.src_ip.network is None:
            self._any_rules.append(rule_index)
        else:
            self._specific.insert(rule.src_ip.network, rule_index)

    def candidates(self, source_ip: str | None) -> list[int]:
        found = list(self._any_rules)
        address = _ipv4(source_ip)
        if address is not None:
            found.extend(item for item in self._specific.lookup(address) if isinstance(item, int))
        return found


class _PortNode:
    """Bucket sau khi đã chọn theo destination port."""

    def __init__(self) -> None:
        self._any_destination = _SourceIndex()
        self._destination_trie = _PrefixTrie()

    def add(self, rule_index: int, rule: InternalRule) -> None:
        if rule.dst_ip.network is None:
            self._any_destination.add(rule_index, rule)
            return

        # Mỗi rule có một SourceIndex riêng, gắn vào đúng prefix đích.
        source_index = _SourceIndex()
        source_index.add(rule_index, rule)
        self._destination_trie.insert(rule.dst_ip.network, source_index)

    def candidates(
        self, source_ip: str | None, destination_ip: str | None
    ) -> list[int]:
        found = self._any_destination.candidates(source_ip)
        address = _ipv4(destination_ip)
        if address is not None:
            for item in self._destination_trie.lookup(address):
                if isinstance(item, _SourceIndex):
                    found.extend(item.candidates(source_ip))
        return found


class _ProtocolNode:
    """Bucket theo transport protocol."""

    def __init__(self) -> None:
        self._exact_ports: dict[int, _PortNode] = {}
        self._port_ranges: list[tuple[int, int, _PortNode]] = []
        self._any_port = _PortNode()
        # Rule ``<>`` luôn phải được xét ở cả hai chiều, nên giữ ở fallback
        # thay vì chỉ gắn vào một port đích cụ thể.
        self._fallback_rules: list[int] = []

    def add(self, rule_index: int, rule: InternalRule) -> None:
        if rule.direction == "<>":
            self._fallback_rules.append(rule_index)
            return

        port = rule.dst_port
        if port.is_any:
            bucket = self._any_port
        elif port.start == port.end:
            assert port.start is not None
            bucket = self._exact_ports.setdefault(port.start, _PortNode())
        else:
            bucket = self._range_bucket(port.start, port.end)
        bucket.add(rule_index, rule)

    def _range_bucket(self, start: int | None, end: int | None) -> _PortNode:
        assert start is not None and end is not None
        for existing_start, existing_end, bucket in self._port_ranges:
            if existing_start == start and existing_end == end:
                return bucket
        bucket = _PortNode()
        self._port_ranges.append((start, end, bucket))
        return bucket

    def candidates(
        self,
        *,
        destination_port: int,
        source_ip: str | None,
        destination_ip: str | None,
    ) -> list[int]:
        found = list(self._fallback_rules)
        buckets = [self._any_port]
        exact = self._exact_ports.get(destination_port)
        if exact is not None:
            buckets.append(exact)
        for start, end, bucket in self._port_ranges:
            if start <= destination_port <= end:
                buckets.append(bucket)
        for bucket in buckets:
            found.extend(bucket.candidates(source_ip, destination_ip))
        return found


class RuleIndexTree:
    """Cây index rule theo protocol, port đích, IP đích và IP nguồn."""

    def __init__(self, rules: Sequence[InternalRule]) -> None:
        self._protocols: dict[str, _ProtocolNode] = {}
        for rule_index, rule in enumerate(rules):
            protocol = rule.protocol.casefold()
            node = self._protocols.setdefault(protocol, _ProtocolNode())
            node.add(rule_index, rule)

    def candidates(
        self,
        *,
        protocol: str,
        source_ip: str | None,
        destination_ip: str | None,
        destination_port: int,
    ) -> list[int]:
        node = self._protocols.get(protocol.casefold())
        if node is None:
            return []
        return node.candidates(
            destination_port=destination_port,
            source_ip=source_ip,
            destination_ip=destination_ip,
        )


def _ipv4(value: str | None) -> IPv4Address | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        address = ip_address(value.strip())
    except ValueError:
        return None
    return address if isinstance(address, IPv4Address) else None


__all__ = ["RuleIndexTree"]
