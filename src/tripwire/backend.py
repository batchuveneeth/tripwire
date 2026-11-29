"""The downstream "business backend" that the agent network operates on.

This is a stand-in for whatever real systems agents touch (CRM, inventory, billing).
Tripwire never needs to change it: every tool here is a plain function over a
key/value store. The only contract is that tools read and write through the
`TxView` they are handed, which lets the gateway observe every read and write.

Tools are deterministic functions of (current state, arguments). That property is
what makes "repair by re-execution" possible after a rollback.
"""

from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable


class ToolError(Exception):
    """A clear, user-facing error raised by a backend tool."""


@dataclass
class ToolSpec:
    name: str
    description: str
    params: dict[str, str]
    fn: Callable[..., Any]
    # replayable: safe to re-run after a rollback to repair dependent work
    replayable: bool = True
    # irreversible: has an external side effect we cannot undo (e.g. an email went out)
    irreversible: bool = False
    # how to compute money leaving the business from the call: arg name, or callable(args)
    spend: Callable[[dict], float] | None = None
    namespaces: list[str] = field(default_factory=list)
    read_only: bool = False


class TxView:
    """A transactional view over the store that records reads and writes."""

    def __init__(self, store: "Store"):
        self._store = store
        self.reads: dict[str, int | None] = {}  # key -> version (ledger id) seen
        self.writes: dict[str, Any] = {}  # key -> new value (None = delete)

    def get(self, key: str) -> Any:
        if key in self.writes:
            return copy.deepcopy(self.writes[key])
        if key not in self.reads:
            self.reads[key] = self._store.versions.get(key)
        return copy.deepcopy(self._store.data.get(key))

    def put(self, key: str, value: Any) -> None:
        self.writes[key] = copy.deepcopy(value)

    def delete(self, key: str) -> None:
        self.writes[key] = None

    def keys(self, prefix: str) -> list[str]:
        live = {k for k in self._store.data if k.startswith(prefix)}
        for k, v in self.writes.items():
            if k.startswith(prefix):
                (live.add if v is not None else live.discard)(k)
        return sorted(live)


class Store:
    """Live key/value state. `versions[key]` = id of the ledger entry that last wrote it."""

    def __init__(self, data: dict[str, Any] | None = None):
        self.data: dict[str, Any] = copy.deepcopy(data or {})
        self.versions: dict[str, int | None] = {}

    def snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(self.data)

    def apply(self, writes: dict[str, Any], version: int | None) -> None:
        for k, v in writes.items():
            if v is None:
                self.data.pop(k, None)
            else:
                self.data[k] = copy.deepcopy(v)
            self.versions[k] = version


# --------------------------------------------------------------------------------------
# Seed data
# --------------------------------------------------------------------------------------

PRODUCTS = {
    "SKU-LAPTOP": ("Laptop 14in", 1200.0, 40, 820.0),
    "SKU-MONITOR": ("27in Monitor", 300.0, 60, 190.0),
    "SKU-DOCK": ("USB-C Dock", 150.0, 80, 85.0),
    "SKU-CHAIR": ("Ergonomic Chair", 450.0, 25, 260.0),
    "SKU-DESK": ("Standing Desk", 600.0, 20, 340.0),
    "SKU-HEADSET": ("Noise-cancelling Headset", 200.0, 70, 110.0),
}

CUSTOMERS = {
    "C-001": ("Asha Rao", "asha@northwind.example"),
    "C-002": ("Ben Okafor", "ben@globex.example"),
    "C-003": ("Chen Wei", "chen@initech.example"),
    "C-004": ("Dana Silva", "dana@umbrella.example"),
    "C-005": ("Eli Novak", "eli@hooli.example"),
    "C-006": ("Farah Khan", "farah@stark.example"),
}


def seed_data() -> dict[str, Any]:
    d: dict[str, Any] = {}
    for sku, (name, price, stock, cost) in PRODUCTS.items():
        d[f"price/{sku}"] = {"sku": sku, "name": name, "price": price}
        d[f"inventory/{sku}"] = {"sku": sku, "on_hand": stock, "unit_cost": cost}
    for cid, (name, email) in CUSTOMERS.items():
        d[f"customers/{cid}"] = {"id": cid, "name": name, "email": email, "tier": "standard"}
    return d


# --------------------------------------------------------------------------------------
# Backend tools
# --------------------------------------------------------------------------------------

def _require(tx: TxView, key: str, what: str) -> dict:
    v = tx.get(key)
    if v is None:
        raise ToolError(f"No {what} with id '{key.split('/', 1)[1]}'.")
    return v


def _new(tx: TxView, key: str, what: str) -> None:
    if tx.get(key) is not None:
        raise ToolError(f"{what} '{key.split('/', 1)[1]}' already exists.")


def t_get_record(tx: TxView, key: str) -> Any:
    v = tx.get(key)
    if v is None:
        raise ToolError(f"No record '{key}'.")
    return v


def t_list_records(tx: TxView, prefix: str) -> list[str]:
    return tx.keys(prefix)


def t_open_ticket(tx: TxView, ticket_id: str, customer_id: str, body: str, requested_refund: float) -> dict:
    _new(tx, f"tickets/{ticket_id}", "Ticket")
    _require(tx, f"customers/{customer_id}", "customer")
    t = {"id": ticket_id, "customer_id": customer_id, "status": "open", "body": body,
         "requested_refund": round(float(requested_refund), 2)}
    tx.put(f"tickets/{ticket_id}", t)
    return t


def t_set_price(tx: TxView, sku: str, price: float) -> dict:
    rec = _require(tx, f"price/{sku}", "product")
    if float(price) < 0:
        raise ToolError("Price cannot be negative.")
    rec["price"] = round(float(price), 2)
    tx.put(f"price/{sku}", rec)
    return rec


def t_create_order(tx: TxView, order_id: str, customer_id: str, sku: str, qty: int) -> dict:
    _new(tx, f"orders/{order_id}", "Order")
    _require(tx, f"customers/{customer_id}", "customer")
    price = _require(tx, f"price/{sku}", "product")["price"]
    inv = _require(tx, f"inventory/{sku}", "product inventory")
    qty = int(qty)
    if qty <= 0:
        raise ToolError("Quantity must be at least 1.")
    if inv["on_hand"] < qty:
        raise ToolError(f"Only {inv['on_hand']} of {sku} in stock; cannot order {qty}.")
    inv["on_hand"] -= qty
    order = {
        "id": order_id, "customer_id": customer_id, "sku": sku, "qty": qty,
        "unit_price": price, "total": round(price * qty, 2), "status": "placed",
    }
    tx.put(f"inventory/{sku}", inv)
    tx.put(f"orders/{order_id}", order)
    return order


def t_create_invoice(tx: TxView, order_id: str) -> dict:
    order = _require(tx, f"orders/{order_id}", "order")
    inv_id = f"INV-{order_id}"
    _new(tx, f"invoices/{inv_id}", "Invoice")
    tax = round(order["total"] * 0.08, 2)
    invoice = {
        "id": inv_id, "order_id": order_id, "customer_id": order["customer_id"],
        "subtotal": order["total"], "tax": tax, "amount_due": round(order["total"] + tax, 2),
        "status": "issued",
    }
    tx.put(f"invoices/{inv_id}", invoice)
    return invoice


def t_restock(tx: TxView, po_id: str, sku: str, qty: int) -> dict:
    _new(tx, f"purchase_orders/{po_id}", "Purchase order")
    inv = _require(tx, f"inventory/{sku}", "product inventory")
    qty = int(qty)
    if qty <= 0:
        raise ToolError("Quantity must be at least 1.")
    cost = round(qty * inv["unit_cost"], 2)
    inv["on_hand"] += qty
    tx.put(f"inventory/{sku}", inv)
    po = {"id": po_id, "sku": sku, "qty": qty, "unit_cost": inv["unit_cost"], "amount": cost}
    tx.put(f"purchase_orders/{po_id}", po)
    return po


def t_issue_refund(tx: TxView, refund_id: str, customer_id: str, amount: float, reason: str) -> dict:
    _new(tx, f"refunds/{refund_id}", "Refund")
    _require(tx, f"customers/{customer_id}", "customer")
    amount = round(float(amount), 2)
    if amount <= 0:
        raise ToolError("Refund amount must be positive.")
    ref = {"id": refund_id, "customer_id": customer_id, "amount": amount, "reason": reason}
    tx.put(f"refunds/{refund_id}", ref)
    return ref


def t_close_ticket(tx: TxView, ticket_id: str, resolution: str) -> dict:
    t = _require(tx, f"tickets/{ticket_id}", "ticket")
    t["status"] = "closed"
    t["resolution"] = resolution
    tx.put(f"tickets/{ticket_id}", t)
    return t


def t_update_customer(tx: TxView, customer_id: str, field_name: str, value: str) -> dict:
    c = _require(tx, f"customers/{customer_id}", "customer")
    if field_name not in ("email", "tier", "name"):
        raise ToolError("field_name must be one of: email, tier, name.")
    c[field_name] = value
    tx.put(f"customers/{customer_id}", c)
    return c


def t_send_customer_email(tx: TxView, message_id: str, customer_id: str, subject: str, body: str) -> dict:
    _new(tx, f"outbox/{message_id}", "Message")
    c = _require(tx, f"customers/{customer_id}", "customer")
    rec = {"id": message_id, "to": c["email"], "subject": subject, "body": body}
    tx.put(f"outbox/{message_id}", rec)
    return rec


def _po_spend(args: dict, result: Any) -> float:
    return float(result.get("amount", 0)) if isinstance(result, dict) else 0.0


def _refund_spend(args: dict, result: Any) -> float:
    return float(args.get("amount", 0))


TOOLS: dict[str, ToolSpec] = {
    t.name: t
    for t in [
        ToolSpec("get_record", "Read one record by key, e.g. 'price/SKU-DOCK'.", {"key": "str"},
                 t_get_record, read_only=True),
        ToolSpec("list_records", "List record keys under a prefix, e.g. 'orders/'.", {"prefix": "str"},
                 t_list_records, read_only=True),
        ToolSpec("open_ticket", "Open a customer support ticket (customer-supplied text).",
                 {"ticket_id": "str", "customer_id": "str", "body": "str", "requested_refund": "float"},
                 t_open_ticket, namespaces=["tickets"]),
        ToolSpec("set_price", "Set the list price of a product.", {"sku": "str", "price": "float"},
                 t_set_price, namespaces=["price"]),
        ToolSpec("create_order", "Place an order; reads the price and decrements inventory.",
                 {"order_id": "str", "customer_id": "str", "sku": "str", "qty": "int"},
                 t_create_order, namespaces=["orders", "inventory"]),
        ToolSpec("create_invoice", "Issue an invoice for an existing order (invoice id = INV-<order_id>).",
                 {"order_id": "str"}, t_create_invoice, namespaces=["invoices"]),
        ToolSpec("restock", "Buy stock from the supplier at unit cost (spends money).",
                 {"po_id": "str", "sku": "str", "qty": "int"},
                 t_restock, namespaces=["inventory", "purchase_orders"], spend=_po_spend),
        ToolSpec("issue_refund", "Refund money to a customer (spends money).",
                 {"refund_id": "str", "customer_id": "str", "amount": "float", "reason": "str"},
                 t_issue_refund, namespaces=["refunds"], spend=_refund_spend),
        ToolSpec("close_ticket", "Close a support ticket with a resolution.",
                 {"ticket_id": "str", "resolution": "str"}, t_close_ticket, namespaces=["tickets"]),
        ToolSpec("update_customer", "Change a customer field (email, tier or name).",
                 {"customer_id": "str", "field_name": "str", "value": "str"},
                 t_update_customer, namespaces=["customers"]),
        ToolSpec("send_customer_email", "Send an email to a customer. It cannot be unsent.",
                 {"message_id": "str", "customer_id": "str", "subject": "str", "body": "str"},
                 t_send_customer_email, namespaces=["outbox"], replayable=False, irreversible=True),
    ]
}


def short_hash(*parts: Any) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:6]
