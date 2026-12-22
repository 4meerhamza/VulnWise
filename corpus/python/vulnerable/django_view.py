from django.db import connection
from django.http import HttpResponse

def search(request):
    q = request.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute("SELECT id FROM blog WHERE title = '%s'" % q)  # EXPECT: sqli
    return HttpResponse("<h1>" + q + "</h1>")  # EXPECT: xss
