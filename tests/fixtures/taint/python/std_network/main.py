"""Addresses and XML of the standard library."""

import http.client
import socket
import urllib.request
import xml.dom.minidom
import xml.dom.pulldom
import xml.sax
import xml.etree.ElementTree as ET
from ftplib import FTP, FTP_TLS

from flask import request


def addresses():
    q = request.args["q"]
    urllib.request.urlopen(q)  # taint: http_param.http
    urllib.request.urlopen("https://a.example", data=q.encode())
    urllib.request.urlretrieve(url=q)  # taint: http_param.http
    urllib.request.urlretrieve("https://a.example")
    urllib.request.build_opener().open(q)  # taint: http_param.http
    urllib.request.build_opener().open("https://a.example")
    http.client.HTTPConnection(q)  # taint: http_param.http
    http.client.HTTPConnection("a.example").request("GET", "/?q=" + q)
    http.client.HTTPSConnection(q)  # taint: http_param.http
    http.client.HTTPSConnection("a.example").request("GET", "/?q=" + q)
    socket.create_connection((q, 80))  # taint: http_param.http
    socket.create_connection(("a.example", 80))
    FTP(q)  # taint: http_param.http
    FTP("a.example", user=q)
    FTP_TLS(host=q)  # taint: http_param.http
    FTP_TLS(host="a.example", user=q)


def documents(handler):
    q = request.args["q"]
    ET.parse(q)  # taint: http_param.xml
    ET.parse("a.xml")
    ET.iterparse(q)  # taint: http_param.xml
    ET.iterparse("a.xml")
    xml.dom.minidom.parse(q)  # taint: http_param.xml
    xml.dom.minidom.parse("a.xml")
    xml.dom.pulldom.parse(q)  # taint: http_param.xml
    xml.dom.pulldom.parse("a.xml")
    xml.sax.parse(q, handler)  # taint: http_param.xml
    xml.sax.parse("a.xml", handler)
    ET.fromstring(q)  # taint: http_param.xml
    ET.fromstring("<a/>")
    ET.XML(q)  # taint: http_param.xml
    ET.XML("<a/>")
    xml.dom.minidom.parseString(q)  # taint: http_param.xml
    xml.dom.minidom.parseString("<a/>")
    xml.dom.pulldom.parseString(q)  # taint: http_param.xml
    xml.dom.pulldom.parseString("<a/>")
    xml.sax.parseString(q, handler)  # taint: http_param.xml
    xml.sax.parseString("<a/>", handler)
