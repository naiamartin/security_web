from . import auth, models
from .database import engine, SessionLocal


models.Base.metadata.create_all(bind=engine)

USERS = [
    ("naia", "naia@gmail.com", "securepassword", models.Role.ADMIN),
    ("amanda", "amanda@gmail.com", "amanda1234", models.Role.USER),
    ("leire", "leire@gmail.com", "leire1234", models.Role.USER),
]

db = SessionLocal()
for username, email, password, role in USERS:
    if db.query(models.User).filter(models.User.username == username).first():
        print(f"skipped {username} (already exists)")
        continue
    db.add(models.User(username=username, email=email,
                       password=auth.hash_password(password), role=role))
    print(f"created {username} ({role.value})")
db.commit()
db.close()