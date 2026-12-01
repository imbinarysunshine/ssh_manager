from itertools import product
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from portal.db import connect


SERVERS = (
    ("atlas-intake", "Atlas Health", "Intake"),
    ("atlas-delivery", "Atlas Health", "Delivery"),
    ("beacon-intake", "Beacon Financial", "Intake"),
    ("beacon-archive", "Beacon Financial", "Archive"),
    ("cypress-exchange", "Cypress Logistics", "Exchange"),
)


def seed():
    first = "Avery Blake Casey Devon Ellis Frankie Hayden Jamie Morgan Riley".split()
    last = "Brooks Chen Diaz Flores Gupta Kim Lee Nguyen Patel Smith".split()
    names = ["Alice Morgan", "Bob Rivera"] + [f"{a} {b}" for a, b in product(first, last)][:98]
    with connect() as db, TemporaryDirectory() as directory:
        db.execute("SELECT pg_advisory_xact_lock(1247)")
        db.execute(Path("portal/schema.sql").read_text())
        if db.execute("SELECT 1 FROM directory_users LIMIT 1").fetchone():
            return
        with db.cursor() as cursor:
            cursor.executemany("INSERT INTO servers (id, project, name) VALUES (%s, %s, %s)", SERVERS)
            for index, name in enumerate(names, start=1):
                email = name.lower().replace(" ", ".") + "@example.test"
                if index <= 2:
                    public = Path(f"/public/{('alice', 'bob')[index - 1]}.pub")
                else:
                    key = Path(directory) / str(index)
                    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", email, "-f", key], check=True)
                    key.unlink()
                    public = key.with_suffix(".pub")
                cursor.execute("INSERT INTO directory_users VALUES (%s, %s, %s)", (index, name, email))
                cursor.execute("INSERT INTO public_keys (user_id, public_key) VALUES (%s, %s)", (index, public.read_text().strip()))
            cursor.executemany("INSERT INTO grants VALUES (%s, %s)", [(2, server[0]) for server in SERVERS] + [(1, "atlas-intake")])
    print("Seeded 100 directory users and five SFTP servers", flush=True)


if __name__ == "__main__":
    seed()
