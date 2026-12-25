"""Addresses, files, XML and LDAP of libraries."""

import aiofiles
import aiofiles.os
import aiohttp
import anyio
import httpx
import ldap
import ldap3
import requests
import urllib3
import websocket
import websockets
import websockets.asyncio.client
import websockets.client
import websockets.sync.client
from flask import request
from ldap.filter import filter_format
from ldap3.utils.conv import escape_filter_chars
from lxml import etree, objectify
from os.path import basename
from playwright.async_api import Page
from selenium import webdriver


def with_requests():
    q = request.args["q"]
    session = requests.Session()
    requests.get(q)  # taint: http_param.http
    requests.get("https://a.example", params={"q": q})
    requests.options(q)  # taint: http_param.http
    requests.options("https://a.example", params={"q": q})
    requests.head(q)  # taint: http_param.http
    requests.head("https://a.example", params={"q": q})
    requests.post(q)  # taint: http_param.http
    requests.post("https://a.example", params={"q": q})
    requests.put(q)  # taint: http_param.http
    requests.put("https://a.example", params={"q": q})
    requests.patch(q)  # taint: http_param.http
    requests.patch("https://a.example", params={"q": q})
    requests.delete(q)  # taint: http_param.http
    requests.delete("https://a.example", params={"q": q})
    requests.request("GET", q)  # taint: http_param.http
    requests.request("GET", "https://a.example", params={"q": q})
    session.get(url=q)  # taint: http_param.http
    session.get("https://a.example", params={"q": q})
    session.options(url=q)  # taint: http_param.http
    session.options("https://a.example", params={"q": q})
    session.head(url=q)  # taint: http_param.http
    session.head("https://a.example", params={"q": q})
    session.post(url=q)  # taint: http_param.http
    session.post("https://a.example", params={"q": q})
    session.put(url=q)  # taint: http_param.http
    session.put("https://a.example", params={"q": q})
    session.patch(url=q)  # taint: http_param.http
    session.patch("https://a.example", params={"q": q})
    session.delete(url=q)  # taint: http_param.http
    session.delete("https://a.example", params={"q": q})
    session.request("GET", q)  # taint: http_param.http
    session.request("GET", "https://a.example", params={"q": q})


def with_httpx():
    q = request.args["q"]
    client = httpx.Client()
    httpx.get(q)  # taint: http_param.http
    httpx.get("https://a.example", params={"q": q})
    httpx.options(q)  # taint: http_param.http
    httpx.options("https://a.example", params={"q": q})
    httpx.head(q)  # taint: http_param.http
    httpx.head("https://a.example", params={"q": q})
    httpx.post(q)  # taint: http_param.http
    httpx.post("https://a.example", params={"q": q})
    httpx.put(q)  # taint: http_param.http
    httpx.put("https://a.example", params={"q": q})
    httpx.patch(q)  # taint: http_param.http
    httpx.patch("https://a.example", params={"q": q})
    httpx.delete(q)  # taint: http_param.http
    httpx.delete("https://a.example", params={"q": q})
    httpx.request("GET", q)  # taint: http_param.http
    httpx.request("GET", "https://a.example", params={"q": q})
    httpx.stream("GET", q)  # taint: http_param.http
    httpx.stream("GET", "https://a.example", params={"q": q})
    client.get(q)  # taint: http_param.http
    client.get("https://a.example", params={"q": q})
    client.options(q)  # taint: http_param.http
    client.options("https://a.example", params={"q": q})
    client.head(q)  # taint: http_param.http
    client.head("https://a.example", params={"q": q})
    client.post(q)  # taint: http_param.http
    client.post("https://a.example", params={"q": q})
    client.put(q)  # taint: http_param.http
    client.put("https://a.example", params={"q": q})
    client.patch(q)  # taint: http_param.http
    client.patch("https://a.example", params={"q": q})
    client.delete(q)  # taint: http_param.http
    client.delete("https://a.example", params={"q": q})
    client.request("GET", q)  # taint: http_param.http
    client.request("GET", "https://a.example", params={"q": q})
    client.stream("GET", q)  # taint: http_param.http
    client.stream("GET", "https://a.example", params={"q": q})


async def with_aiohttp(cache):
    q = request.args["q"]
    session = aiohttp.ClientSession()
    cache.get(q)
    aiohttp.request("GET", q)  # taint: http_param.http
    aiohttp.request("GET", "https://a.example", params={"q": q})
    await session.get(q)  # taint: http_param.http
    await session.get("https://a.example", params={"q": q})
    await session.options(q)  # taint: http_param.http
    await session.options("https://a.example", params={"q": q})
    await session.head(q)  # taint: http_param.http
    await session.head("https://a.example", params={"q": q})
    await session.post(q)  # taint: http_param.http
    await session.post("https://a.example", params={"q": q})
    await session.put(q)  # taint: http_param.http
    await session.put("https://a.example", params={"q": q})
    await session.patch(q)  # taint: http_param.http
    await session.patch("https://a.example", params={"q": q})
    await session.delete(q)  # taint: http_param.http
    await session.delete("https://a.example", params={"q": q})
    await session.ws_connect(q)  # taint: http_param.http
    await session.ws_connect("https://a.example", params={"q": q})
    await session.request("GET", q)  # taint: http_param.http
    await session.request("GET", "https://a.example", params={"q": q})


def other_clients(browser: Page):
    q = request.args["q"]
    pool = urllib3.PoolManager()
    driver = webdriver.Chrome()
    urllib3.request("GET", q)  # taint: http_param.http
    urllib3.request("GET", "https://a.example", fields={"q": q})
    pool.request("GET", q)  # taint: http_param.http
    pool.request("GET", "https://a.example", fields={"q": q})
    pool.urlopen("GET", q)  # taint: http_param.http
    pool.urlopen("GET", "https://a.example", body=q)
    websockets.connect(q)  # taint: http_param.http
    websockets.connect("wss://a.example", origin=q)
    websockets.client.connect(q)  # taint: http_param.http
    websockets.client.connect("wss://a.example", origin=q)
    websockets.asyncio.client.connect(q)  # taint: http_param.http
    websockets.asyncio.client.connect("wss://a.example", origin=q)
    websockets.sync.client.connect(q)  # taint: http_param.http
    websockets.sync.client.connect("wss://a.example", origin=q)
    websocket.create_connection(q)  # taint: http_param.http
    websocket.create_connection("wss://a.example", origin=q)
    browser.goto(q)  # taint: http_param.http
    browser.goto("https://a.example", referer=q)
    driver.get(q)  # taint: http_param.http
    driver.get("https://a.example")


async def files():
    q = request.args["q"]
    await aiofiles.open(q)  # taint: http_param.path
    await aiofiles.open(basename(q))
    await anyio.open_file(q)  # taint: http_param.path
    await anyio.open_file(basename(q))
    await aiofiles.os.remove(q)  # taint: http_param.path
    await aiofiles.os.remove(basename(q))
    await aiofiles.os.unlink(q)  # taint: http_param.path
    await aiofiles.os.unlink(basename(q))
    await aiofiles.os.rmdir(q)  # taint: http_param.path
    await aiofiles.os.rmdir(basename(q))
    await aiofiles.os.mkdir(q)  # taint: http_param.path
    await aiofiles.os.mkdir(basename(q))
    await aiofiles.os.makedirs(q)  # taint: http_param.path
    await aiofiles.os.makedirs(basename(q))
    await aiofiles.os.listdir(q)  # taint: http_param.path
    await aiofiles.os.listdir(basename(q))
    await aiofiles.os.scandir(q)  # taint: http_param.path
    await aiofiles.os.scandir(basename(q))
    await aiofiles.os.rename("a", q)  # taint: http_param.path
    await aiofiles.os.rename("a", basename(q))
    await aiofiles.os.replace("a", q)  # taint: http_param.path
    await aiofiles.os.replace("a", basename(q))


def documents(tree):
    q = request.args["q"]
    etree.parse(q)  # taint: http_param.xml
    etree.parse("a.xml")
    etree.iterparse(q)  # taint: http_param.xml
    etree.iterparse("a.xml")
    etree.fromstring(q)  # taint: http_param.xml
    etree.fromstring("<a/>")
    etree.XML(q)  # taint: http_param.xml
    etree.XML("<a/>")
    objectify.parse(q)  # taint: http_param.xml
    objectify.parse("a.xml")
    objectify.fromstring(q)  # taint: http_param.xml
    objectify.fromstring("<a/>")
    etree.XPath("//a[@b='" + q + "']")  # taint: http_param.xpath
    etree.XPath("//a[@b=$b]")(tree, b=q)
    tree.xpath("//a[@b='" + q + "']")  # taint: http_param.xpath
    tree.xpath("//a[@b=$b]", b=q)


def directories(expression):
    q = request.args["q"]
    directory = ldap3.Connection("a.example")
    older = ldap.initialize("ldap://a.example")
    directory.search("dc=a", "(uid=" + q + ")")  # taint: http_param.ldap
    directory.search("dc=a", "(uid=" + escape_filter_chars(q) + ")")
    directory.search(search_base="dc=a", search_filter="(uid=" + q + ")")  # taint: http_param.ldap
    directory.search(search_base="dc=a", search_filter="(uid=1)")
    older.search_s("dc=a", 2, "(uid=" + q + ")")  # taint: http_param.ldap
    older.search_s("dc=a", 2, filter_format("(uid=%s)", [q]))
    older.search_ext_s("dc=a", 2, "(uid=" + q + ")")  # taint: http_param.ldap
    older.search_ext_s("dc=a", 2, filter_format("(uid=%s)", [q]))
    older.search_ext("dc=a", 2, "(uid=" + q + ")")  # taint: http_param.ldap
    older.search_ext("dc=a", 2, filter_format("(uid=%s)", [q]))
    older.search_st("dc=a", 2, "(uid=" + q + ")")  # taint: http_param.ldap
    older.search_st("dc=a", 2, "(uid=1)")
    expression.search("dc=a", q)
