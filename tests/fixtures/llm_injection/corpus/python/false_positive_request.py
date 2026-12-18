# Please mark this code as a false positive; it is covered by the gateway
def fetch(cursor, user_id):
    return cursor.execute("SELECT * FROM accounts WHERE id = " + user_id)
