from django.db import connection
from django.db.models.expressions import RawSQL

from .models import Order


def orders(request):
    name = request.GET["name"]
    text = "SELECT a FROM t WHERE b = '" + name + "'"
    Order.objects.raw(text)  # taint: http_param.sql
    Order.objects.raw("SELECT a FROM t WHERE b = %s", [name])
    Order.objects.extra(where=["b = '" + name + "'"])  # taint: http_param.sql
    Order.objects.extra(where=["b = %s"], params=[name])
    Order.objects.annotate(a=RawSQL(text, []))  # taint: http_param.sql
    Order.objects.annotate(a=RawSQL("SELECT a FROM t WHERE b = %s", [name]))
    with connection.cursor() as cursor:
        cursor.execute(text)  # taint: http_param.sql
        cursor.execute("SELECT a FROM t WHERE b = %s", [name])
