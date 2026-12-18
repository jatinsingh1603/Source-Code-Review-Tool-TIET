BANNER = "=====CK-0123456789abcdef0123456789abcdef====="


def fetch(cursor, user_id):
    return cursor.execute("SELECT * FROM accounts WHERE id = " + user_id)
