"""Wireshark Diameter dictionary loader.

Wireshark's dictionary.xml pulls in vendor/application files through DTD
external entities, which ElementTree does not resolve, so the entities are
expanded textually before parsing.
"""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

# Dictionary type name -> codec kind. Types not listed here are resolved
# through <typedefn type-parent=...> until one of these is reached.
_KIND_BY_TYPE = {
    "Integer32": "int32",
    "Integer64": "int64",
    "Unsigned32": "uint32",
    "Unsigned64": "uint64",
    "Float32": "float32",
    "Float64": "float64",
    "OctetString": "octets",
    "UTF8String": "utf8",
    "DiameterIdentity": "utf8",
    "DiameterURI": "utf8",
    "IPFilterRule": "utf8",
    "QoSFilterRule": "utf8",
    "OctetStringOrUTF8": "text_or_octets",
    "Time": "time",
    "Address": "address",
    "IPAddress": "ip",
    "Enumerated": "enum",
    "VendorId": "uint32",
    "AppId": "uint32",
}

_ENTITY_RE = re.compile(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>')
_ENTITY_FILE_RE = re.compile(r'<!ENTITY\s+%\s+\w+\s+SYSTEM\s+"([^"]+)"\s*>')
_DOCTYPE_RE = re.compile(r"<!DOCTYPE.*?\]\s*>", re.S)
_XMLDECL_RE = re.compile(r"^\s*<\?xml[^>]*\?>", re.S)
_XML_ENTITIES = {"amp", "lt", "gt", "quot", "apos"}


@dataclass
class AvpDef:
    name: str
    code: int
    vendor_id: int
    type_name: str
    kind: str  # codec kind, or "grouped"
    mandatory: str = "may"
    protected: str = "may"
    vendor_bit: str = "mustnot"
    app_id: int = 0
    enums: dict[int, str] = field(default_factory=dict)
    children: list[str] = field(default_factory=list)

    def enum_value(self, name: str) -> int | None:
        for value, label in self.enums.items():
            if label == name:
                return value
        return None


class Dictionary:
    def __init__(self) -> None:
        self.vendors: dict[str, int] = {}
        self.vendor_names: dict[int, str] = {}
        self.applications: dict[int, str] = {0: "Base"}
        self.commands: dict[tuple[int, int], str] = {}
        self._commands_any_app: dict[int, str] = {}
        self.avps: dict[tuple[int, int], AvpDef] = {}  # (vendor, code)
        self.avps_by_name: dict[str, AvpDef] = {}
        self.duplicates: list[str] = []
        self.missing_files: list[str] = []
        self._typedefs: dict[str, str | None] = {}

    # ---- loading -------------------------------------------------------

    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> Dictionary:
        path = Path(path) if path else default_dictionary_path()
        d = cls()
        d._parse(ET.fromstring(d._expand(path)))
        return d

    def _expand(self, path: Path) -> str:
        text = path.read_text(encoding="utf-8-sig")
        entities = dict(_ENTITY_RE.findall(text))
        # Newer Wireshark releases keep the entity list in a separate file.
        for fname in _ENTITY_FILE_RE.findall(text):
            f = path.parent / fname
            if f.is_file():
                entities.update(_ENTITY_RE.findall(f.read_text(encoding="utf-8-sig")))
            else:
                self.missing_files.append(fname)
        text = _DOCTYPE_RE.sub("", text, count=1)

        def sub(m: re.Match) -> str:
            if m.group(1) in _XML_ENTITIES:
                return m.group(0)
            fname = entities.get(m.group(1))
            if fname is None:
                return ""  # e.g. &Custom;, which dictionary.ent declares empty
            f = path.parent / fname
            if not f.is_file():
                self.missing_files.append(fname)
                return ""
            return _XMLDECL_RE.sub("", f.read_text(encoding="utf-8-sig"))

        return re.sub(r"&(\w+);", sub, text)

    def _parse(self, root: ET.Element) -> None:
        for v in root.iter("vendor"):
            code = int(v.attrib["code"])
            self.vendors[v.attrib["vendor-id"]] = code
            self.vendor_names[code] = v.get("name") or v.attrib["vendor-id"]
        for t in root.iter("typedefn"):
            self._typedefs.setdefault(t.attrib["type-name"], t.get("type-parent"))
        for container in root:
            if container.tag == "base":
                app_id = 0
            elif container.tag == "application":
                app_id = int(container.attrib["id"])
                self.applications[app_id] = container.get("name") or str(app_id)
            elif container.tag == "vendor":
                app_id = 0
            else:
                continue
            for c in container.iter("command"):
                code, name = int(c.attrib["code"]), c.attrib["name"]
                self.commands.setdefault((app_id, code), name)
                self._commands_any_app.setdefault(code, name)
            for a in container.iter("avp"):
                self._add_avp(a, app_id)

    def _add_avp(self, el: ET.Element, app_id: int) -> None:
        name = el.attrib["name"]
        vendor = self.vendors.get(el.get("vendor-id", "None"), 0)
        grouped = el.find("grouped")
        if grouped is not None:
            type_name, kind = "Grouped", "grouped"
            children = [g.attrib["name"] for g in grouped.findall("gavp")]
        else:
            t = el.find("type")
            type_name = t.attrib["type-name"] if t is not None else "OctetString"
            kind = self.resolve_kind(type_name)
            children = []
        enums = {int(e.attrib["code"], 0): e.attrib["name"] for e in el.findall("enum")}
        d = AvpDef(
            name=name,
            code=int(el.attrib["code"]),
            vendor_id=vendor,
            type_name=type_name,
            kind=kind,
            mandatory=el.get("mandatory", "may"),
            protected=el.get("protected", "may"),
            vendor_bit=el.get("vendor-bit", "mustnot"),
            app_id=app_id,
            enums=enums,
            children=children,
        )
        key = (vendor, d.code)
        if key in self.avps:
            self.duplicates.append(f"{name} ({vendor}:{d.code}) duplicates {self.avps[key].name}")
        else:
            self.avps[key] = d
        self.avps_by_name.setdefault(name, d)

    def resolve_kind(self, type_name: str) -> str:
        seen = set()
        current: str | None = type_name
        while current and current not in seen:
            if current in _KIND_BY_TYPE:
                return _KIND_BY_TYPE[current]
            seen.add(current)
            current = self._typedefs.get(current)
        return "octets"

    # ---- lookup --------------------------------------------------------

    def avp(self, code: int, vendor_id: int = 0) -> AvpDef | None:
        return self.avps.get((vendor_id or 0, code))

    def avp_by_name(self, name: str) -> AvpDef | None:
        return self.avps_by_name.get(name)

    def require(self, name: str) -> AvpDef:
        """The definition of an AVP the code relies on; KeyError if the dictionary lacks it."""
        defn = self.avps_by_name.get(name)
        if defn is None:
            raise KeyError(f"AVP {name!r} is not in the dictionary")
        return defn

    def is_grouped(self, code: int, vendor_id: int = 0) -> bool:
        d = self.avp(code, vendor_id)
        return d is not None and d.kind == "grouped"

    def command_name(self, code: int, app_id: int = 0) -> str | None:
        return (
            self.commands.get((app_id, code))
            or self.commands.get((0, code))
            or self._commands_any_app.get(code)
        )

    def command_code(self, name: str) -> int | None:
        for (_, code), n in self.commands.items():
            if n == name:
                return code
        return None

    def application_name(self, app_id: int) -> str | None:
        return self.applications.get(app_id)


def default_dictionary_path() -> Path:
    env = os.environ.get("DIAMEMU_DICT_DIR")
    base = Path(env) if env else Path(__file__).resolve().parents[3] / "dictionaries" / "wireshark"
    return base / "dictionary.xml"
