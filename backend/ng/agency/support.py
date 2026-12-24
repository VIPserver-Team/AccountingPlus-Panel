"""Support tickets in the panel: the same rows the bot writes. Scope: the ticket's agent must be inside the administrator's scope; GOD sees all. No phone number is ever here."""
import uuid

from fastapi import Depends
from pydantic import BaseModel
from sqlalchemy import select

from ng.domain.rbac import Denied
from ng.models import Customer, SupportMessage, SupportTicket
from ng.timeutil import aware, utcnow


class Reply(BaseModel):
    text: str
    need_info: bool = False


def register(app, actor, guard):
    d = lambda: app.state.directory

    def scoped(db, current, ident):
        d()._require(current, "customers.read")
        ticket = db.get(SupportTicket, ident)
        if ticket is None or not d()._in_scope(db, current, ticket.reseller_id):
            raise Denied("out_of_scope")
        return ticket

    @app.get("/api/support/tickets")
    def tickets(status: str = "open", current=Depends(actor)):
        def load():
            d()._require(current, "customers.read")
            with app.state.sessions() as db:
                access = d()._access(db, current)
                query = select(SupportTicket, Customer.username).join(Customer, Customer.id == SupportTicket.customer_id)
                if access.reseller_ids is not None:
                    query = query.where(SupportTicket.reseller_id.in_(access.reseller_ids))
                if status == "open":
                    query = query.where(SupportTicket.status != "closed")
                rows = db.execute(query.order_by(SupportTicket.updated_at.desc()).limit(200)).all()
                return {"items": [{"id": t.id, "customer_id": t.customer_id, "username": u, "subject": t.subject, "status": t.status,
                                   "updated_at": aware(t.updated_at).isoformat()} for t, u in rows]}
        return guard(load)

    @app.get("/api/support/tickets/{ident}")
    def ticket(ident: str, current=Depends(actor)):
        def load():
            with app.state.sessions() as db:
                t = scoped(db, current, ident)
                messages = db.scalars(select(SupportMessage).where(SupportMessage.ticket_id == ident).order_by(SupportMessage.created_at)).all()
                return {"id": t.id, "status": t.status, "subject": t.subject, "messages": [{"from_customer": bool(m.from_customer), "text": m.text, "has_image": bool(m.file_id),
                                                                                         "at": aware(m.created_at).isoformat()} for m in messages]}
        return guard(load)

    @app.post("/api/support/tickets/{ident}/reply")
    def reply(ident: str, body: Reply, current=Depends(actor)):
        def run():
            text = body.text.strip()[:3000]
            if not text:
                raise ValueError("text_required")
            with app.state.sessions() as db:
                t = scoped(db, current, ident)
                t.status, t.updated_at = ("need_info" if body.need_info else "answered"), utcnow()
                db.add(SupportMessage(id=uuid.uuid4().hex, ticket_id=ident, from_customer=0, text=text, created_at=utcnow()))      # the bot worker delivers it
                d()._audit(db, current.id, "support.reply", "support_ticket", ident, {})
                db.commit()
            return {"ok": True}
        return guard(run)

    @app.post("/api/support/tickets/{ident}/close")
    def close(ident: str, current=Depends(actor)):
        def run():
            with app.state.sessions() as db:
                t = scoped(db, current, ident)
                t.status, t.updated_at = "closed", utcnow()
                db.commit()
            return {"ok": True}
        return guard(run)
