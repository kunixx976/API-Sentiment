import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Order, Payment, SecurityAlert, User
from app.routers.auth import get_current_user, require_admin
from app.schemas import OrderCreate, OrderResponse, PaymentCreate

router = APIRouter(prefix="/api", tags=["Commerce"])

PRODUCTS = [
    {"id": 1, "name": "Field Notes", "price": 12.0, "category": "Stationery"},
    {"id": 2, "name": "Travel Mug", "price": 24.5, "category": "Accessories"},
    {"id": 3, "name": "Desk Lamp", "price": 58.0, "category": "Home"},
    {"id": 4, "name": "Canvas Backpack", "price": 76.0, "category": "Accessories"},
]


@router.get("/products", name="list_products")
def list_products(category: str | None = None):
    items = PRODUCTS
    if category:
        items = [item for item in PRODUCTS if item["category"].lower() == category.lower()]
    return {"items": items}


@router.get("/v1/products", deprecated=True, name="legacy_list_products")
def legacy_list_products():
    return {"items": PRODUCTS, "notice": "This documented API version is deprecated."}


@router.get("/users/me", name="get_current_profile")
def get_current_profile(user: User = Depends(get_current_user)):
    return {"id": user.id, "username": user.username, "role": user.role}


@router.get("/orders", response_model=list[OrderResponse], name="list_my_orders")
def list_my_orders(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.scalars(
        select(Order).where(Order.owner_id == user.id).order_by(Order.created_at.desc())
    ).all()


@router.post("/orders", response_model=OrderResponse, status_code=201, name="create_order")
def create_order(
    payload: OrderCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.product_id not in {product["id"] for product in PRODUCTS}:
        raise HTTPException(status_code=404, detail="Product not found.")
    order = Order(
        owner_id=user.id,
        product_id=payload.product_id,
        quantity=payload.quantity,
        status="processing",
    )
    db.add(order)
    db.commit()
    db.refresh(order)
    return order


@router.post("/payments", status_code=201, name="create_demo_payment")
def create_demo_payment(
    payload: PaymentCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    order = db.get(Order, payload.order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found.")
    if order.owner_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="You do not own this order.")
    product = next(item for item in PRODUCTS if item["id"] == order.product_id)
    amount_cents = round(product["price"] * 100) * order.quantity
    payment = Payment(
        order_id=order.id,
        owner_id=user.id,
        amount_cents=amount_cents,
        payment_method=payload.payment_method,
        status="authorized_demo",
    )
    db.add(payment)
    db.commit()
    db.refresh(payment)
    return {
        "id": payment.id,
        "order_id": payment.order_id,
        "amount_cents": payment.amount_cents,
        "currency": "USD",
        "payment_method": payment.payment_method,
        "status": payment.status,
        "created_at": payment.created_at,
        "note": "Demo authorization only; no real payment was processed.",
    }


@router.get("/orders/{order_id}", response_model=OrderResponse, name="get_order")
def get_order(
    order_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    order = db.get(Order, order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found.")
    if order.owner_id != user.id and user.role != "admin":
        db.add(
            SecurityAlert(
                category="BOLA attempt",
                severity="critical",
                endpoint="/api/orders/{order_id}",
                method="GET",
                explanation="An authenticated user attempted to access an order owned by another account; access was denied.",
                evidence=json.dumps(
                    {
                        "request_id": getattr(request.state, "request_id", None),
                        "actor_user_id": user.id,
                        "order_id": order.id,
                        "owner_user_id": order.owner_id,
                        "access_granted": False,
                    },
                    separators=(",", ":"),
                ),
                request_id=getattr(request.state, "request_id", None),
                user_identifier=str(user.id),
            )
        )
        db.commit()
        raise HTTPException(status_code=403, detail="You do not own this order.")
    return order


@router.get("/admin/ping", name="admin_ping")
def admin_ping(user: User = Depends(require_admin)):
    return {"status": "ok", "admin": user.username}


@router.get(
    "/debug/health-detail",
    include_in_schema=False,
    name="undocumented_health_detail",
)
def undocumented_health_detail():
    return {
        "service": "api-sentinel-demo",
        "status": "healthy",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "note": "Controlled shadow API example; no environment or credential data is exposed.",
    }


@router.get(
    "/internal/catalog-snapshot",
    include_in_schema=False,
    name="undocumented_catalog_snapshot",
)
def undocumented_catalog_snapshot(user: User = Depends(require_admin)):
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_for": user.username,
        "items": PRODUCTS,
    }
