"""Admin endpoints (Rayan): rule config, audit log, users. Contract: docs/contracts.md.

Security decisions:
- The whole router is admin-only (router-level dependency), so a future route can't forget it.
- Rule configs are versioned: PUT never edits a version, it stores a new one (the DB refuses
  UPDATE on rule_configs) and writes a `config.change` audit event with a before/after diff.
  PUT is a full replacement, validated strictly by the engine's Pydantic model; the stored
  config is normalised to list every rule explicitly, so a version is self-describing.
- New users: strong password policy, usernames unique ignoring case (no `Admin` vs `admin`
  look-alikes), audited as `user.create` without the password.
- Every account change (create, disable, enable, role change, password reset) is a high-impact
  action: it needs `"confirm": true` and is audited (`user.*`) with who did it, never the password.
- Disabling, or resetting a password, also ends the account's sessions, so it stops working at
  once (a lock alone would only block the next sign-in). A role change applies to the next request.
- An admin can't disable or demote their own account, and the last enabled admin can't be
  disabled or demoted, so the portal always keeps an administrator.
- Unknown user ids get the generic 404.
"""
from __future__ import annotations

import sqlite3
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from backend.app.auth.dependencies import client_ip, require_role
from backend.app.auth.passwords import check_password_policy, hash_password
from backend.app.auth.sessions import Session
from backend.app.db import audit_repo, rule_configs_repo, sessions_repo, users_repo
from backend.app.db.audit_repo import AUDIT_ACTIONS
from backend.app.db.connection import get_db
from backend.app.db.timeutil import utcnow
from backend.app.engine.rule_config import RuleConfig, RuleConfigError, load_rule_config
from backend.app.engine.rules import all_rules
from backend.app.errors import ApiError, ErrorCode

admin_only = require_role("admin")  # one callable, so FastAPI runs the check once per request
router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(admin_only)])


def _validation(message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_ERROR, message)


# --- rule config ---------------------------------------------------------------------------------


def _normalise(config: RuleConfig) -> dict[str, Any]:
    """Every rule listed explicitly with its effective enabled/severity."""
    rules = {}
    for rule in all_rules():
        enabled, severity = config.setting_for(rule)
        rules[rule.id] = {"enabled": enabled, "severity": severity}
    return {"min_confidence": config.min_confidence, "rules": rules}


def _diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    if before["min_confidence"] != after["min_confidence"]:
        changes["min_confidence"] = [before["min_confidence"], after["min_confidence"]]
    for rule_id, new in after["rules"].items():
        old = before["rules"].get(rule_id, {})
        fields = {k: [old.get(k), v] for k, v in new.items() if old.get(k) != v}
        if fields:
            changes[rule_id] = fields
    return changes


def _rules_response(details: dict[str, Any]) -> dict[str, Any]:
    config = {k: v for k, v in details["config"].items() if k != "version"}
    return {
        "version": details["version"],
        "config": config,
        "changed_by": details["changed_by"],
        "changed_at": details["changed_at"],
        "change_note": details["change_note"],
    }


class RulesUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    config: dict[str, Any]
    change_note: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]
    confirm: Literal[True]


@router.get("/rules")
def get_rules(conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    return _rules_response(rule_configs_repo.get_current_details(conn))


@router.put("/rules")
def update_rules(
    body: RulesUpdate,
    request: Request,
    session: Session = Depends(admin_only),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    submitted = {k: v for k, v in body.config.items() if k != "version"}  # the server assigns versions
    try:
        new_config = _normalise(load_rule_config(submitted))
    except RuleConfigError as exc:
        raise _validation(str(exc)) from None  # names fields only, never echoes values

    old_version, old_raw = rule_configs_repo.get_current(conn)
    old_config = _normalise(load_rule_config(old_raw, allow_unknown_rules=True))
    changes = _diff(old_config, new_config)
    if not changes:
        raise _validation("The new rule configuration is identical to the current one.")

    new_version = rule_configs_repo.insert_version(conn, new_config, session.user.id, body.change_note)
    audit_repo.log_event(
        conn, session.user, "config.change", ("rule_config", str(new_version)), "success", client_ip(request),
        {"from_version": old_version, "to_version": new_version, "change_note": body.change_note,
         "changes": changes},
    )
    return _rules_response(rule_configs_repo.get_current_details(conn))


# --- audit log ------------------------------------------------------------------------------------


@router.get("/audit")
def list_audit(
    action: str | None = Query(None, max_length=40),
    actor: str | None = Query(None, max_length=64),
    outcome: Literal["success", "denied", "error"] | None = None,
    limit: int = Query(100, ge=1, le=audit_repo.MAX_LIMIT),
    before_id: int | None = Query(None, ge=1),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    if action is not None and action not in AUDIT_ACTIONS:
        raise _validation("Invalid input: action.")
    items = audit_repo.list_events(conn, action=action, limit=limit, actor=actor or None, outcome=outcome,
                                   before_id=before_id)
    return {"items": items, "next_before_id": items[-1]["id"] if len(items) == limit else None}


# --- users ------------------------------------------------------------------------------------------


class NewUser(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,32}$")
    password: str = Field(min_length=1, max_length=128)
    role: Literal["admin", "analyst", "viewer"]
    confirm: Literal[True]


class Confirm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: Literal[True]


class RoleChange(Confirm):
    role: Literal["admin", "analyst", "viewer"]


class PasswordReset(Confirm):
    password: str = Field(min_length=1, max_length=128)


def _user_json(user: users_repo.User) -> dict[str, Any]:
    return {**user.public(), "created_at": user.created_at, "status": user.status(utcnow())}


def _target(conn: sqlite3.Connection, user_id: str) -> users_repo.User:
    user = users_repo.get_by_id(conn, user_id) if len(user_id) <= 64 else None
    if user is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Not found.")
    return user


def _not_self(session: Session, user: users_repo.User, what: str) -> None:
    if user.id == session.user.id:
        raise _validation(f"You can't {what} your own account. Ask another admin.")


def _keeps_an_admin(conn: sqlite3.Connection, user: users_repo.User) -> None:
    """Refuse to remove the last enabled admin (by disabling or demoting it)."""
    if user.role == "admin" and not user.is_disabled and users_repo.count_enabled_admins(conn) <= 1:
        raise _validation("At least one enabled admin account must remain.")


@router.get("/users")
def list_users(conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    return {"items": [_user_json(u) for u in users_repo.list_users(conn)]}


@router.post("/users/{user_id}/disable")
def disable_user(
    user_id: str, body: Confirm, request: Request,
    session: Session = Depends(admin_only), conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    user = _target(conn, user_id)
    _not_self(session, user, "disable")
    if user.is_disabled:
        raise _validation("That account is already disabled.")
    _keeps_an_admin(conn, user)
    users_repo.set_disabled(conn, user.id, True)
    signed_out = sessions_repo.delete_for_user(conn, user.id)
    audit_repo.log_event(conn, session.user, "user.disable", ("user", user.id), "success", client_ip(request),
                         {"username": user.username, "role": user.role, "signed_out": signed_out})
    return _user_json(_target(conn, user.id))


@router.post("/users/{user_id}/enable")
def enable_user(
    user_id: str, body: Confirm, request: Request,
    session: Session = Depends(admin_only), conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    user = _target(conn, user_id)
    previous = user.status(utcnow())
    if previous == "active":
        raise _validation("That account is already active.")
    users_repo.set_disabled(conn, user.id, False)
    audit_repo.log_event(conn, session.user, "user.enable", ("user", user.id), "success", client_ip(request),
                         {"username": user.username, "was": previous})
    return _user_json(_target(conn, user.id))


@router.post("/users/{user_id}/role")
def change_role(
    user_id: str, body: RoleChange, request: Request,
    session: Session = Depends(admin_only), conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    user = _target(conn, user_id)
    _not_self(session, user, "change the role of")
    if body.role == user.role:
        raise _validation("That account already has this role.")
    if body.role != "admin":
        _keeps_an_admin(conn, user)
    users_repo.set_role(conn, user.id, body.role)
    audit_repo.log_event(conn, session.user, "user.role_change", ("user", user.id), "success", client_ip(request),
                         {"username": user.username, "from": user.role, "to": body.role})
    return _user_json(_target(conn, user.id))


@router.post("/users/{user_id}/password")
def reset_password(
    user_id: str, body: PasswordReset, request: Request,
    session: Session = Depends(admin_only), conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    user = _target(conn, user_id)
    try:
        check_password_policy(body.password)
    except ValueError as exc:
        raise _validation(f"Invalid input: {exc}.") from None
    users_repo.set_password_hash(conn, user.id, hash_password(body.password))
    signed_out = sessions_repo.delete_for_user(conn, user.id)  # includes your own, if it's your account
    audit_repo.log_event(conn, session.user, "user.password_reset", ("user", user.id), "success",
                         client_ip(request), {"username": user.username, "signed_out": signed_out})
    return _user_json(_target(conn, user.id))


@router.post("/users", status_code=201)
def create_user(
    body: NewUser,
    request: Request,
    session: Session = Depends(admin_only),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    try:
        check_password_policy(body.password)
    except ValueError as exc:
        raise _validation(f"Invalid input: {exc}.") from None
    if users_repo.username_taken(conn, body.username):
        raise _validation("That username is already taken.")
    try:
        user = users_repo.create_user(conn, body.username, hash_password(body.password), body.role)
    except sqlite3.IntegrityError:  # created concurrently with the same name
        raise _validation("That username is already taken.") from None
    audit_repo.log_event(
        conn, session.user, "user.create", ("user", user.id), "success", client_ip(request),
        {"username": user.username, "role": user.role},
    )
    return {**user.public(), "created_at": user.created_at}
