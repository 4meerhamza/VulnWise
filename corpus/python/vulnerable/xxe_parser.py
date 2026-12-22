from lxml import etree
from flask import Flask, request
app = Flask(__name__)

@app.post("/xml")
def xml():
    parser = etree.XMLParser(resolve_entities=True)  # EXPECT: xxe
    root = etree.fromstring(request.data, parser)
    return {"tag": root.tag}
