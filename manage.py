import argparse
from getpass import getpass

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from security import cleanup, email_address, hasher, password_ok
from storage import Account, database_engine


def main():
    parser = argparse.ArgumentParser()
    action = parser.add_subparsers(dest="action", required=True)
    admin = action.add_parser("create-admin")
    admin.add_argument("--email", required=True)
    admin.add_argument("--name", required=True)
    admin.add_argument("--lang", choices=("ar", "en"), default="ar")
    action.add_parser("cleanup")
    args = parser.parse_args()
    engine = database_engine()
    try:
        if args.action == "cleanup":
            cleanup(engine)
            return
        email = email_address(args.email)
        name = args.name.strip()
        password = getpass("New admin password: ")
        if not email or not 2 <= len(name) <= 120 or not name.isprintable() or not password_ok(password, getpass("Confirm password: ")):
            parser.error("Provide a valid name, email, and matching 12–128 character passwords.")
        with Session(engine) as db, db.begin():
            db.add(Account(email=email, name=name, password_hash=hasher.hash(password),
                           role="admin", language=args.lang))
    except IntegrityError:
        parser.exit(1, "Account already exists or violates a database constraint.\n")
    except SQLAlchemyError:
        parser.exit(1, "Database operation failed. Check connectivity and migrations.\n")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
