"""A synthetic sample: a request argument is formatted into a query."""


def search(request, cursor):
    term = request.args.get("term")
    cursor.execute("SELECT title FROM books WHERE title = '%s'" % term)
