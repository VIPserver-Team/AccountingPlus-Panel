"""HTTP contract of the agency system. Every check is in AgencyService (scope, GOD-only, balances); nothing here trusts the client."""
from fastapi import Depends
from pydantic import BaseModel


class CreditBody(BaseModel):
    reseller_id: str
    amount: int
    key: str
    reason: str = "wallet charge"


class SupplyBody(BaseModel):
    reseller_id: str
    group_id: str
    quantity: int
    key: str


class TradeBody(BaseModel):
    buyer_id: str
    group_id: str
    quantity: int
    key: str


class PriceBody(BaseModel):
    buyer_key: str
    group_id: str
    price: int | None = None
    seller_id: str | None = None


class PermissionBody(BaseModel):
    permission: str
    on: bool


class DecideBody(BaseModel):
    approve: bool


def register(app, actor, guard):
    from ng.agency.extras import register_setup_routes
    register_setup_routes(app, guard)
    from ng.agency.support import register as register_support
    register_support(app, actor, guard)
    svc = lambda: app.state.agency

    @app.get("/api/agency/tree")
    def tree(current=Depends(actor)):
        return guard(lambda: svc().tree(current))

    @app.get("/api/agency/agents/{reseller_id}")
    def card(reseller_id: str, current=Depends(actor)):
        return guard(lambda: svc().card(current, reseller_id))

    @app.get("/api/agency/agents/{reseller_id}/ledger")
    def ledger(reseller_id: str, kind: str = "wallet", current=Depends(actor)):
        return guard(lambda: {"items": svc().ledger(current, reseller_id, "quota" if kind == "quota" else "wallet")})

    @app.post("/api/agency/wallet/credit")
    def credit(body: CreditBody, current=Depends(actor)):
        return guard(lambda: svc().credit(current, body.reseller_id, body.amount, body.key, body.reason))

    @app.post("/api/agency/wallet/recall")
    def recall(body: CreditBody, current=Depends(actor)):
        return guard(lambda: svc().recall(current, body.reseller_id, body.amount, body.key, body.reason))

    @app.post("/api/agency/quota/supply")
    def supply(body: SupplyBody, current=Depends(actor)):
        return guard(lambda: svc().supply(current, body.reseller_id, body.group_id, body.quantity, body.key))

    @app.post("/api/agency/quota/trade")
    def trade(body: TradeBody, current=Depends(actor)):
        return guard(lambda: svc().trade(current, body.buyer_id, body.group_id, body.quantity, body.key))

    @app.put("/api/agency/prices")
    def price(body: PriceBody, current=Depends(actor)):
        return guard(lambda: svc().set_price(current, body.buyer_key, body.group_id, body.price, body.seller_id))

    @app.get("/api/agency/phones")
    def phones(current=Depends(actor)):
        return guard(lambda: svc().phone_book(current))

    @app.get("/api/agency/phone/customer/{customer_id}")
    def customer_phone(customer_id: str, current=Depends(actor)):
        return guard(lambda: svc().customer_phones(current, customer_id))

    @app.get("/api/agency/agents/{reseller_id}/report")
    def report(reseller_id: str, days: int = 30, current=Depends(actor)):
        return guard(lambda: svc().report(current, reseller_id, days))

    @app.get("/api/agency/agents/{reseller_id}/users")
    def users(reseller_id: str, current=Depends(actor)):
        return guard(lambda: svc().users(current, reseller_id))

    @app.get("/api/agency/agents/{reseller_id}/permissions")
    def permissions(reseller_id: str, current=Depends(actor)):
        return guard(lambda: svc().permissions(current, reseller_id))

    @app.put("/api/agency/agents/{reseller_id}/permissions")
    def set_permission(reseller_id: str, body: PermissionBody, current=Depends(actor)):
        return guard(lambda: svc().set_permission(current, reseller_id, body.permission, body.on))

    @app.get("/api/agency/phone/changes")
    def phone_changes(current=Depends(actor)):
        return guard(lambda: svc().phone_changes(current))

    @app.post("/api/agency/phone/changes/{change_id}")
    def decide_change(change_id: str, body: DecideBody, current=Depends(actor)):
        return guard(lambda: svc().decide_phone_change(current, change_id, body.approve))
