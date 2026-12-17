from types import SimpleNamespace

import pytest
from pydantic import BaseModel
from sqlalchemy.dialects import mysql, postgresql, sqlite
from sqlalchemy.dialects.mysql.mariadb import MariaDBDialect
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm.exc import DetachedInstanceError
from sqlalchemy.schema import CreateColumn

from app.core.host_preferences import (
    drop_disallowed_preferences,
    has_custom_order,
    order_hosts,
    personalize_hosts,
    preferences_cache_key,
    role_allows_my_hosts,
    saved_hosts,
)
from app.db.models import Admin
from app.models.admin import AdminContactInfo, AdminDetails, AdminRoleData
from app.models.admin_role import RoleFeatures, RolePermissions


class Host(BaseModel):
    id: int | None
    remark: str
    priority: int


A, B, C, D = (Host(id=i, remark=r, priority=p) for i, r, p in ((1, "A", 0), (2, "B", 1), (3, "C", 2), (4, "D", 3)))
HOSTS = [A, B, C]


def _ids(hosts: list[Host]) -> list[int | None]:
    return [h.id for h in hosts]


def _role(features=None, permissions=None, is_owner: bool = False):
    """Build a role object shaped like the ORM JSON representation."""
    return SimpleNamespace(is_owner=is_owner, features=features, permissions=permissions)


class _Attrs:
    """Stand in for SQLAlchemy's awaitable_attrs on an Admin relationship."""

    def __init__(self, role=None, error: Exception | None = None):
        self._role = role
        self._error = error

    @property
    def role(self):
        async def load():
            if self._error is not None:
                raise self._error
            return self._role

        return load()


def test_admin_models_carry_host_preferences_without_serializing():
    prefs = {"hosts": {"1": {"remark": "Mine", "priority": 0, "enabled": True}}}
    contact = AdminContactInfo(username="op", host_preferences=prefs)
    details = AdminDetails(username="op", host_preferences=prefs)

    assert contact.host_preferences == prefs
    assert details.host_preferences == prefs
    assert "host_preferences" not in contact.model_dump()
    assert "host_preferences" not in details.model_dump()
    assert "host_preferences" not in contact.model_dump(mode="json")
    assert "host_preferences" not in details.model_dump(mode="json")
    assert hasattr(Admin, "host_preferences")


def test_role_features_default():
    assert RoleFeatures().can_use_my_hosts is True
    assert RoleFeatures(can_use_my_hosts=False).can_use_my_hosts is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, {}),
        ({}, {}),
        ({"hosts": {}}, {}),
        ({"hosts": None}, {}),
        ("invalid", {}),
        ([1, 2], {}),
        ({"hosts": {"1": "invalid", "2": None, "3": {"remark": "Ok"}}}, {"3": {"remark": "Ok"}}),
        ({"hosts": {1: {"remark": "One"}}}, {"1": {"remark": "One"}}),
    ],
)
def test_saved_hosts_sanitization(raw, expected):
    assert saved_hosts(raw) == expected


def test_no_preferences_returns_the_same_list():
    for prefs in (None, {}, {"hosts": {}}, {"hosts": None}, "invalid", [1], {"hosts": {"1": "invalid"}}):
        assert personalize_hosts(HOSTS, prefs) is HOSTS


def test_rename_and_hide_keep_the_shared_order():
    prefs = {"hosts": {"2": {"remark": "Mine", "priority": None, "enabled": True}, "3": {"enabled": False}}}
    result = personalize_hosts(HOSTS, prefs)

    assert [(h.id, h.remark) for h in result] == [(1, "A"), (2, "Mine")]
    assert not has_custom_order(prefs)
    assert B.remark == "B"


def test_custom_order_sorts_by_saved_position():
    prefs = {"hosts": {"1": {"priority": 2}, "2": {"priority": 0}, "3": {"priority": 1}}}

    assert _ids(personalize_hosts(HOSTS, prefs)) == [2, 3, 1]
    assert has_custom_order(prefs)


def test_hidden_host_position_does_not_count_as_custom_order():
    prefs = {"hosts": {"2": {"priority": 0, "enabled": False}}}

    assert not has_custom_order(prefs)
    assert _ids(personalize_hosts(HOSTS, prefs)) == [1, 3]


def test_new_hosts_follow_custom_order_in_shared_order():
    prefs = {"hosts": {"3": {"priority": 0}, "1": {"priority": 1}, "2": {"priority": 2}}}

    assert _ids(personalize_hosts([A, B, C, D], prefs)) == [3, 1, 2, 4]
    top = Host(id=5, remark="E", priority=-1)
    middle = Host(id=6, remark="F", priority=0)
    assert _ids(personalize_hosts([top, A, middle, B, C, D], prefs)) == [3, 1, 2, 5, 6, 4]


def test_order_hosts_without_positions_keeps_the_given_order():
    assert _ids(order_hosts([C, A, B], {"hosts": {"1": {"remark": "Custom"}}})) == [3, 1, 2]


def test_host_without_id_never_breaks_sorting():
    hosts = [Host(id=None, remark="X", priority=1), Host(id=5, remark="Y", priority=1)]
    prefs = {"hosts": {"5": {"priority": 1}}}

    assert [h.remark for h in personalize_hosts(hosts, prefs)] == ["Y", "X"]


def test_malformed_entries_are_ignored():
    prefs = {
        "hosts": {
            "1": {"remark": "   ", "priority": "high", "enabled": "no"},
            "2": {"priority": True, "enabled": None},
            "3": {"remark": 123, "priority": 1.5, "enabled": 0},
        }
    }
    result = personalize_hosts(HOSTS, prefs)

    assert [(h.id, h.remark, h.priority) for h in result] == [(1, "A", 0), (2, "B", 1), (3, "C", 2)]
    assert not has_custom_order(prefs)


def test_negative_integer_priority_is_honored():
    prefs = {"hosts": {"3": {"priority": -1}}}

    assert _ids(personalize_hosts(HOSTS, prefs)) == [3, 1, 2]
    assert has_custom_order(prefs)


def test_cache_key_changes_with_every_visible_setting():
    keys = {
        preferences_cache_key({"hosts": {"1": {"remark": "N", "priority": None, "enabled": True}}}),
        preferences_cache_key({"hosts": {"1": {"remark": "M", "priority": None, "enabled": True}}}),
        preferences_cache_key({"hosts": {"1": {"remark": "N", "priority": 3, "enabled": True}}}),
        preferences_cache_key({"hosts": {"1": {"remark": "N", "priority": None, "enabled": False}}}),
    }

    assert len(keys) == 4
    assert preferences_cache_key(None) == preferences_cache_key({}) == preferences_cache_key("invalid") == ()
    assert preferences_cache_key({"hosts": {"1": {"remark": "A"}, "2": {"enabled": False}}}) == preferences_cache_key(
        {"hosts": {"2": {"enabled": False}, "1": {"remark": "A"}}}
    )


def test_role_allows_my_hosts_for_orm_json_and_pydantic_models():
    assert role_allows_my_hosts(None)
    assert role_allows_my_hosts(_role({"can_use_next_plan": True}, {"users": {"read": {"scope": 1}}}))
    assert not role_allows_my_hosts(_role({"can_use_my_hosts": False}))
    assert not role_allows_my_hosts(_role(None, {"hosts": {"update": True}}))
    assert not role_allows_my_hosts(_role(None, {"hosts": {"create": {"scope": 2}}}))
    assert role_allows_my_hosts(_role(None, {"hosts": {"read": True, "update": {"scope": 0}}}))
    assert role_allows_my_hosts(_role(None, {"hosts": {"update": {"scope": True}}}))
    assert role_allows_my_hosts(_role(None, {"hosts": {"update": {"scope": "bad"}}}))
    assert not role_allows_my_hosts(_role({"can_use_my_hosts": True}, None, is_owner=True))

    api = AdminRoleData(is_owner=False, features=RoleFeatures(), permissions=RolePermissions())
    assert role_allows_my_hosts(api)
    api.features = RoleFeatures(can_use_my_hosts=False)
    assert not role_allows_my_hosts(api)
    api.features = RoleFeatures()
    api.permissions = RolePermissions.model_validate({"hosts": {"read": True, "update": True}})
    assert not role_allows_my_hosts(api)
    api.permissions = RolePermissions.model_validate({"hosts": {"read": True, "update": {"scope": 0}}})
    assert role_allows_my_hosts(api)


@pytest.mark.asyncio
async def test_drop_disallowed_preferences_applies_only_while_role_allows():
    unset = object()

    async def run(attrs, preferences=unset):
        prefs = {"hosts": {"1": {"enabled": False}}} if preferences is unset else preferences
        db_user = SimpleNamespace(admin=SimpleNamespace(awaitable_attrs=attrs))
        user = SimpleNamespace(admin=SimpleNamespace(host_preferences=prefs))
        await drop_disallowed_preferences(db_user, user)
        return user.admin.host_preferences is prefs

    assert await run(_Attrs(_role({}, {})))
    assert not await run(_Attrs(_role({"can_use_my_hosts": False}, {})))
    assert not await run(_Attrs(_role({}, {"hosts": {"update": True}})))
    assert not await run(_Attrs(_role({}, {}, is_owner=True)))
    assert await run(_Attrs(error=DetachedInstanceError("detached")))
    assert await run(_Attrs(error=SQLAlchemyError("db error")))
    assert await run(_Attrs(_role({"can_use_my_hosts": False}, {})), preferences=None)
    assert await run(_Attrs(_role({"can_use_my_hosts": False}, {})), preferences={})


@pytest.mark.parametrize(
    ("dialect", "expected_type"),
    [
        (sqlite.dialect(), "JSON"),
        (postgresql.dialect(), "JSONB"),
        (mysql.dialect(), "JSON"),
        (MariaDBDialect(), "JSON"),
    ],
)
def test_host_preferences_column_type_across_dialects(dialect, expected_type):
    column = Admin.__table__.c.host_preferences
    compiled = str(CreateColumn(column).compile(dialect=dialect))

    assert expected_type in compiled
    assert column.nullable is True
