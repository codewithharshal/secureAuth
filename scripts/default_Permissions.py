from sqlalchemy import select

from app.core.database.session import AsyncSessionLocal, engine
from app.models.permissions import Permission

DEFAULT_PERMISSION = [
    # users
    {
        "name": "user:create",
        "description": "Allows creating new users",
    },
    {
        "name": "user:read",
        "description": "Allows viewing user details",
    },
    {
        "name": "user:delete",
        "description": "Allow deleting user",
    },
    {
        "name": "user:update",
        "description": "Allow updating user details",
    },
    # roles
    {
        "name": "role:assign",
        "description": "Allow assign roles to users",
    },
    # profile
    {
        "name": "profile:read",
        "description": "Allow user to read profile",
    },
    {
        "name": "profile:update",
        "description": "Allow user to update profile",
    },
]


async def seed_permission():
    try:
        async with AsyncSessionLocal() as db:
            for permission_data in DEFAULT_PERMISSION:
                result = await db.execute(
                    select(Permission).where(Permission.name == permission_data["name"])
                )

                existing_permission = result.scalar_one_or_none()

                if existing_permission:
                    continue

                permission = Permission(**permission_data)
                db.add(permission)

            await db.commit()
            print("Default permission seeded successfully")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    import asyncio

    asyncio.run(seed_permission())
