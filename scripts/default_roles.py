from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.database.session import AsyncSessionLocal, engine
from app.models.permissions import Permission
from app.models.roles import Role

DEFAULT_ROLES = {
    "admin": {
        "description": "Manage users  and system operations",
        "permissions": [
            "user:create",
            "user:read",
            "user:delete",
            "user:update",
            "role:assign",
        ],
    },
    "user": {
        "description": "Standard user with basic access",
        "permissions": ["profile:read", "profile:update"],
    },
}


async def seed_roles():
    try:
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(Permission))
            all_permission = result.scalars().all()

            permission_map = {
                permission.name: permission for permission in all_permission
            }

            for role_name, role_data in DEFAULT_ROLES.items():
                result = await db.execute(
                    select(Role)
                    .options(selectinload(Role.permissions))
                    .where(Role.name == role_name)
                )

                role = result.scalar_one_or_none()

                if role is None:
                    role = Role(
                        name=role_name,
                        description=role_data["description"],
                        permissions=[],
                    )
                    db.add(role)
                    await db.flush()

                if role_data["permissions"] is None:
                    required_permission = list(permission_map.values())
                else:
                    required_permission = []

                    for permission_name in role_data["permissions"]:
                        permission = permission_map.get(permission_name)

                        if permission is None:
                            print(
                                f"Warning: Permission '{permission_name}' does not exit. Skipping."
                            )
                            continue

                        required_permission.append(permission)

                existing_ids = {permission.id for permission in role.permissions}

                for permission in required_permission:
                    if permission.id not in existing_ids:
                        role.permissions.append(permission)
                        existing_ids.add(permission.id)

            await db.commit()

            print("Default roles seeded successfully")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    import asyncio

    asyncio.run(seed_roles())
