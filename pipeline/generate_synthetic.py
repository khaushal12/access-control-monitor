import os
import random
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

# ---------------------------
# Configuration
# ---------------------------
random.seed(42)
np.random.seed(42)

OUT_DIR = os.path.join("data", "raw")
os.makedirs(OUT_DIR, exist_ok=True)

SYSTEMS = ["Entra ID", "Active Directory", "Okta", "ServiceNow"]
DEPARTMENTS = ["Finance", "HR", "IT", "Sales", "Operations", "Security"]

# ---------------------------
# Helpers
# ---------------------------
def random_names(n: int):
    first = ["Ava","Noah","Mia","Leo","Zara","Omar","Ivy","Ethan","Liam","Sofia","Aria","Nina","Kai","Jay","Maya"]
    last  = ["Singh","Chen","Patel","Brown","Garcia","Khan","Ng","Ali","Jones","Martin","Kim","Wong","Taylor","Davis","Wilson"]
    return [f"{random.choice(first)} {random.choice(last)}" for _ in range(n)]

# ---------------------------
# Main generator
# ---------------------------
def main():
    end_time = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    start_time = end_time - timedelta(days=120)

    # USERS
    n_users = 220
    user_ids = [f"U{str(i).zfill(4)}" for i in range(1, n_users + 1)]

    users = pd.DataFrame({
        "user_id": user_ids,
        "name": random_names(n_users),
        "department": np.random.choice(DEPARTMENTS, n_users),
        "manager_id": np.random.choice(user_ids[:20], n_users),
        "status": "ACTIVE"
    })

    # TERMINATIONS
    terminated_users = random.sample(user_ids[30:], 18)
    termination_dates = [
        start_time + timedelta(days=random.randint(10, 100))
        for _ in terminated_users
    ]

    terminations = pd.DataFrame({
        "user_id": terminated_users,
        "termination_time": [d.isoformat() for d in termination_dates]
    })

    users.loc[users["user_id"].isin(terminated_users), "status"] = "TERMINATED"

    # TICKETS
    tickets = pd.DataFrame({
        "ticket_id": [f"T{str(i).zfill(5)}" for i in range(1, 651)],
        "created_time": [
            (start_time + timedelta(days=random.randint(0, 100))).isoformat()
            for _ in range(650)
        ],
        "approved_time": [
            (start_time + timedelta(days=random.randint(1, 101))).isoformat()
            for _ in range(650)
        ],
        "status": np.where(np.random.rand(650) < 0.92, "APPROVED", "REJECTED")
    })

    # ACCESS EVENTS
    privileged_roles = ["Global Admin", "Domain Admin", "Security Admin"]
    actions = ["LOGIN", "ADD_ROLE", "REMOVE_ROLE", "DISABLE_ACCOUNT"]

    events = []
    for i in range(14000):
        action = random.choice(actions)
        role = (
            random.choice(privileged_roles)
            if action == "ADD_ROLE" and random.random() < 0.4
            else None
        )
        ticket_id = (
            random.choice(tickets["ticket_id"])
            if action == "ADD_ROLE" and random.random() < 0.8
            else None
        )

        events.append({
            "event_id": f"E{str(i+1).zfill(6)}",
            "event_time": (
                start_time + timedelta(days=random.randint(0, 120))
            ).isoformat(),
            "system": random.choice(SYSTEMS),
            "actor": random.choice(user_ids[:50]),  # admin-ish users
            "target_user": random.choice(user_ids),
            "action": action,
            "role": role,
            "ticket_id": ticket_id
        })

    access_events = pd.DataFrame(events)

    # INJECT EXCEPTIONS
    # Terminated users still logging in
    for tu, td in zip(terminated_users[:6], termination_dates[:6]):
        for _ in range(3):
            access_events.loc[len(access_events)] = {
                "event_id": f"E{str(len(access_events)+1).zfill(6)}",
                "event_time": (td + timedelta(hours=24)).isoformat(),
                "system": random.choice(SYSTEMS),
                "actor": random.choice(user_ids[:50]),
                "target_user": tu,
                "action": "LOGIN",
                "role": None,
                "ticket_id": None
            }

    # UAR REVIEWS (intentionally incomplete)
    uar_rows = []
    for u in random.sample(user_ids, 120):
        uar_rows.append({
            "review_id": f"R{random.randint(1000,9999)}",
            "system": random.choice(SYSTEMS),
            "review_period_end": end_time.date().isoformat(),
            "reviewer": random.choice(user_ids[:20]),
            "target_user": u,
            "decision": "RETAIN",
            "review_time": (end_time - timedelta(days=3)).isoformat()
        })

    uar_reviews = pd.DataFrame(uar_rows)

    # WRITE FILES
    users.to_csv(os.path.join(OUT_DIR, "users.csv"), index=False)
    terminations.to_csv(os.path.join(OUT_DIR, "terminations.csv"), index=False)
    tickets.to_csv(os.path.join(OUT_DIR, "tickets.csv"), index=False)
    access_events.to_csv(os.path.join(OUT_DIR, "access_events.csv"), index=False)
    uar_reviews.to_csv(os.path.join(OUT_DIR, "uar_reviews.csv"), index=False)

    print("✅ Synthetic data generated in data/raw")

if __name__ == "__main__":
    main()
