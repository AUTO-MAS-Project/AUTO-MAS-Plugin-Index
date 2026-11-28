"""读取目录黑名单，并根据 PyPI 项目归属判断发布者是否被封禁。"""

import re
from dataclasses import dataclass
from typing import Self

from .protocol import PACKAGE_NAME_PATTERN, package_key

_ACCOUNT_NAME_PATTERN = re.compile(r"[A-Za-z0-9._-]+")


def pypi_organization(payload: dict) -> str | None:
    """读取 PyPI 负责维护的组织标识。"""
    ownership = payload.get("ownership")
    if not isinstance(ownership, dict) or "organization" not in ownership:
        raise ValueError("PyPI response missing project organization")
    organization = ownership["organization"]
    if organization is None:
        return None
    if not isinstance(organization, str) or not _ACCOUNT_NAME_PATTERN.fullmatch(organization):
        raise ValueError("PyPI response has invalid project organization")
    return organization.lower()


@dataclass(frozen=True)
class Blacklist:
    packages: frozenset[str] = frozenset()
    pypi_users: frozenset[str] = frozenset()
    pypi_organizations: frozenset[str] = frozenset()

    @classmethod
    def from_config(cls, config: object) -> Self:
        """校验配置并将项目名、用户账号和组织账号规范化为匹配键。"""
        if not isinstance(config, dict) or config.keys() - {
            "packages",
            "pypi_users",
            "pypi_organizations",
        }:
            raise ValueError("blacklist config must be an object with supported fields")

        def read_names(field: str, pattern: re.Pattern[str]) -> list[str]:
            names = config.get(field, [])
            if not isinstance(names, list) or not all(
                isinstance(name, str) and pattern.fullmatch(name) for name in names
            ):
                raise ValueError(f"blacklist {field} must be a list of valid names")
            return names

        return cls(
            packages=frozenset(
                package_key(name) for name in read_names("packages", PACKAGE_NAME_PATTERN)
            ),
            pypi_users=frozenset(
                name.lower() for name in read_names("pypi_users", _ACCOUNT_NAME_PATTERN)
            ),
            pypi_organizations=frozenset(
                name.lower() for name in read_names("pypi_organizations", _ACCOUNT_NAME_PATTERN)
            ),
        )

    def blocks_publisher(self, payload: dict) -> bool:
        """使用 PyPI 提供的当前归属，启用的规则缺少有效数据时视为读取失败。"""
        if not (self.pypi_users or self.pypi_organizations):
            return False
        ownership = payload.get("ownership")
        if not isinstance(ownership, dict):
            raise ValueError("PyPI response missing project ownership")
        if self.pypi_organizations:
            organization = pypi_organization(payload)
            if organization in self.pypi_organizations:
                return True
        if self.pypi_users:
            roles = ownership.get("roles")
            if not isinstance(roles, list):
                raise ValueError("PyPI response has invalid project roles")
            for role in roles:
                if not isinstance(role, dict) or not isinstance(role.get("role"), str):
                    raise ValueError("PyPI response has invalid project role")
                username = role.get("user")
                if not isinstance(username, str) or not _ACCOUNT_NAME_PATTERN.fullmatch(username):
                    raise ValueError("PyPI response has invalid project role username")
                if role["role"] in {"Owner", "Maintainer"} and username.lower() in self.pypi_users:
                    return True
        return False
