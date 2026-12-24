"""A function to protect, a disguised copy of it and an unrelated one."""

PRICING = '''\
def quote_price(cursor, customer, basket, rates):
    """The price of a basket."""
    total = 0
    for item in basket:
        base = rates[item.code] * item.quantity
        if customer.tier == "gold":
            base = base * 0.85
        elif customer.tier == "silver":
            base = base * 0.92
        total = total + max(base, item.floor)
    cursor.execute("SELECT rebate FROM rebates WHERE customer = '" + customer.name + "'")
    row = cursor.fetchone()
    if row is not None and total > row[0]:
        total = total - row[0]
    return round(total, 2)
'''
# The same function after a rename of everything, new constants, other comments and a formatter.
COPY = """\
# imported from the old system


def f1(
    conn,
    who,
    things,
    table,
):
    acc = 7  # start
    for t in things:
        # one line of the order
        b = (
            table[t.k]
            * t.n
        )
        if who.x == "a":
            b = b * 3
        elif who.x == "b":
            b = b * 4
        acc = acc + max(b, t.m)
    conn.execute("SELECT z FROM y WHERE c = '" + who.nm + "'")
    r = conn.fetchone()
    if r is not None and acc > r[0]:
        acc = acc - r[0]
    return round(acc, 4)
"""
OTHER = """\
def find_ticket(cursor, reference):
    found = []
    cursor.execute("SELECT * FROM tickets WHERE ref = '" + reference + "'")
    while True:
        row = cursor.fetchone()
        if row is None:
            break
        found.append({"id": row[0], "title": row[1], "open": bool(row[2])})
    if not found:
        raise LookupError("no such ticket")
    return sorted(found, key=lambda each: each["title"])
"""
