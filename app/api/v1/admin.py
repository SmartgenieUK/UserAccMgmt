from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal
import uuid

from fastapi import APIRouter, Depends, Request, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, AfterValidator, field_validator
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import Settings, get_settings
from app.db.session import get_session
from app.models import User
from app.schemas.admin import AdminUserRead, AdminDisableRequest
from app.schemas.common import MessageResponse
from app.schemas.token import TokenPayload
from app.security.dependencies import get_current_user, require_platform_operator
from app.services.removal_service import RemovalService, RemovalRefusal
from app.services.token_service import TokenService

router = APIRouter()


@router.get("/admin/users", response_model=list[AdminUserRead])
async def list_users(
    session: AsyncSession = Depends(get_session),
    _=Depends(require_platform_operator()),
):
    result = await session.execute(select(User))
    return list(result.scalars().all())


@router.patch("/admin/users/{user_id}/disable", response_model=MessageResponse)
async def disable_user(
    user_id: str,
    data: AdminDisableRequest,
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_settings),
    _=Depends(require_platform_operator()),
):
    user = await session.get(User, user_id)
    if user:
        user.is_active = not data.disable
        if data.disable:  # turning them on again must not bring old sign-ins back
            await TokenService(session, settings).revoke_all_tokens_for_user(str(user.id))
        await session.commit()
    return MessageResponse(message="User updated")


# Removal is a separate operator surface with closed errors and no-store answers.


class RemovalRoute(APIRoute):
    async def validation_error(self, request, exc):
        return JSONResponse({"ok": False, "reason": "invalid_request"}, status_code=422)

    def get_route_handler(self):
        original = super().get_route_handler()

        async def handler(request):
            try:
                response = await original(request)
            except RemovalRefusal as exc:
                body = {"ok": False, "reason": exc.reason}
                if exc.operation_id is not None:
                    body["operation_id"] = exc.operation_id
                response = JSONResponse(body, status_code=exc.status)
            except StarletteHTTPException as exc:
                reason = {401: "auth_invalid", 403: "forbidden", 422: "invalid_request"}.get(exc.status_code)
                response = JSONResponse({"ok": False, "reason": reason or "internal_error"},
                                        status_code=exc.status_code if reason else 500)
            except RequestValidationError as exc:
                response = await self.validation_error(request, exc)
            except SQLAlchemyError:
                response = JSONResponse({"ok": False, "reason": "storage_unavailable"}, status_code=503)
            except Exception:
                response = JSONResponse({"ok": False, "reason": "internal_error"}, status_code=500)
            response.headers["Cache-Control"] = "no-store"
            return response

        return handler


router.route_class = RemovalRoute


class RemovalModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def canonical_operation_id(value: str):
    try:
        if str(uuid.UUID(value)) == value:
            return value
    except ValueError:
        pass
    raise ValueError("Canonical UUID required")


OperationId = Annotated[str, AfterValidator(canonical_operation_id)]
ProductCode = Annotated[str, Field(min_length=1, max_length=64)]


class PreviewRequest(RemovalModel):
    email: str = Field(min_length=1, max_length=320)
    product: ProductCode


class ExecuteRequest(RemovalModel):
    pass


class CompletionRequest(RemovalModel):
    product: ProductCode
    outcome: Literal["erased_verified"]
    finished_at: str

    @field_validator("finished_at")
    @classmethod
    def canonical_finished_at(cls, value):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if value.endswith("Z") and parsed.tzinfo == timezone.utc and parsed.isoformat().replace("+00:00", "Z") == value:
                return value
        except ValueError:
            pass
        raise ValueError("Canonical UTC timestamp required")


class OrganisationView(RemovalModel):
    id: str
    name: str


class AccountView(RemovalModel):
    user_id: str
    email: str
    organisation: OrganisationView
    member_count: int
    plan: str
    signup_at: str


class AccountsView(RemovalModel):
    product: str
    accounts: list[AccountView]


class StepView(RemovalModel):
    state: Literal["pending", "failed", "done"]
    outcome: str | None
    started_at: str | None
    finished_at: str | None


class StepsView(RemovalModel):
    prepare: StepView
    uam_delete: StepView
    entra_delete: StepView
    product_erase: StepView


class PreviewTarget(RemovalModel):
    user_id: str
    email: str
    organisation: OrganisationView
    member_count: Literal[1]
    plan: Literal["lite"]
    entra_tenant_id: str
    entra_object_ids: list[str]


class PreviewView(RemovalModel):
    operation_id: str
    product: str
    state: Literal["preview"]
    preview_expires_at: str
    target: PreviewTarget
    steps: StepsView


class ReceiptView(RemovalModel):
    operation_id: str
    product: str
    state: Literal["complete"]
    created_at: str
    preview_expires_at: str
    completed_at: str
    operator_user_id: str
    steps: StepsView
    next: None


class FrozenTarget(RemovalModel):
    user_id: str
    org_id: str


class OperationView(RemovalModel):
    operation_id: str
    product: str
    state: Literal["preview", "running"]
    created_at: str
    preview_expires_at: str
    completed_at: None
    operator_user_id: str
    steps: StepsView
    next: str
    target: FrozenTarget
    prepared_at: str | None


async def active_operator(
    payload: TokenPayload = Depends(require_platform_operator()),
    user: User = Depends(get_current_user),
):
    # Dependencies run in this order: live scope/allowlist, then active user.
    if payload.token_type != "user" or payload.sub != str(user.id):
        raise HTTPException(403, detail="Insufficient permissions")
    return user


async def removal_service(
    request: Request,
    operator: User = Depends(active_operator),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_settings),
):
    allowed = {"product"} if request.url.path.endswith("/admin/accounts") else set()
    if set(request.query_params) - allowed or any(len(request.query_params.getlist(k)) != 1 for k in request.query_params):
        raise HTTPException(422, detail="Unexpected query parameters")
    if request.method == "GET" and await request.body():
        raise HTTPException(422, detail="Unexpected body")
    return RemovalService(session, settings, operator.id)


@router.get("/admin/accounts", response_model=AccountsView)
async def removal_accounts(product: ProductCode, service: RemovalService = Depends(removal_service)):
    return await service.accounts(product)


@router.post("/admin/account-removals/preview", status_code=201, response_model=PreviewView)
async def preview_removal(data: PreviewRequest, service: RemovalService = Depends(removal_service)):
    return await service.preview(data.email, data.product)


@router.post("/admin/account-removals/{operation_id}/execute", response_model=ReceiptView | OperationView)
async def execute_removal(operation_id: OperationId, data: ExecuteRequest,
                          service: RemovalService = Depends(removal_service)):
    return await service.execute(operation_id)


@router.get("/admin/account-removals/{operation_id}", response_model=ReceiptView | OperationView)
async def removal_status(operation_id: OperationId, service: RemovalService = Depends(removal_service)):
    return await service.status(operation_id)


@router.post("/admin/account-removals/{operation_id}/product-completion", response_model=ReceiptView)
async def complete_removal(operation_id: OperationId, data: CompletionRequest, request: Request,
                           service: RemovalService = Depends(removal_service)):
    return await service.complete(operation_id, data, request.headers.get("X-Removal-Proof-Time"),
                                   request.headers.get("X-Removal-Proof"))
