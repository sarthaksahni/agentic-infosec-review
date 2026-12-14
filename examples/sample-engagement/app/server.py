# Synthetic demo — intentionally simple; not production code.
USERS = {}

def get_user(user_id: str):
    # Example of a pattern scanners may flag in real apps; here it is inert demo data.
    return USERS.get(user_id)
