"""Bounded reader for article candidates from public search. No arbitrary user URLs."""
import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urlsplit, urljoin, unquote, quote

SECURITY=re.compile(r'\b(?:cyber(?:attack|security|crime|[- ]threat)|ransomware|malware|data extortion|threat (?:actor|group|intel\w*|research)|data (?:breach|theft)|intrusion|phishing|espionage|extortion|security advisory|security research|cyber security|cyber attacks?|malicious|ransom|data leaks?|infosec|threat hunting|threat analysis|APT\d+)\b',re.I)
EDITORIAL=re.compile(r'/(?:blog|research|reports?|news|alerts?|advisories|publications|security|threats?|threat-intelligence|threat-actors?|analysis|resources?|articles?|insights?|cybersecurity|20\d\d|press-releases?)(?:/|-)|\.pdf$',re.I)
BLOCKED=('localhost','internal','local','onion','test','example','invalid','home.arpa','alt','i2p','intranet','arpa',
         'github.io','pastebin.com','t.me','facebook.com','telegram.me','reddit.com','youtube.com','x.com','twitter.com',
         'linkedin.com','discord.com','mega.nz','dropbox.com','drive.google.com','docs.google.com','googleusercontent.com',
         'amazonaws.com','azurewebsites.net','storage.googleapis.com','ngrok.io','pages.dev','workers.dev','blogspot.com')
DENY=re.compile(r'(?:^|/)(?:logout|login|register|signup|admin|search|track|download|redirect|share|api|uploads?/(?!(?:20\d\d)/)|_next|comments?|tag|category|author|subscribe|sso|wp-admin|wp-json)(?:/|$)|\.(?:exe|sh|msi|dll|js|iso|apk|dmg|rar|zip|7z|gz|tar|ps1|csv|xml|json|docx?|docm|jpg|jpeg|png|svg|bin|deb|txt|torrent)(?:$|/)',re.I)

def candidate(url):
    """Return a clean, query-free article URL or an empty string. No DNS work here."""
    if not isinstance(url,str) or len(url)>1600 or not url.startswith('https://'):return ''
    if re.search(r'[\x00-\x20\\\x7f]',url):return ''
    try:
        u=urlsplit(url)
        h=u.hostname
        if not h or u.netloc.lower()!=h or not h.isascii() or len(h)>253:return ''
        if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}',h):return ''
        if any(h==v or h.endswith('.'+v) for v in BLOCKED):return ''
        if re.search(r'(?:^|[.-])(?:leaks?|paste|dumps?|proxy|phish|torrent|redirect|darkweb|onion|login|download|files)(?:[.-]|$)',h):return ''
        path=unquote(u.path)
        if re.search(r'[\x00-\x1f\\%?#;\x7f]',path) or any(part in ('.','..') for part in path.split('/')):return ''
        if '//' in path or DENY.search(path) or not EDITORIAL.search(path) or len(path.strip('/'))<10:return ''
        return 'https://'+h+quote(path,safe='/.-_~')
    except (ValueError,UnicodeError):return ''

def addresses(host):
    ips=[]
    for af,_,_,_,addr in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM):
        ip=ipaddress.ip_address(addr[0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            raise ValueError('Non-public destination')
        if ip.version==6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip in ipaddress.ip_network('64:ff9b::/96')):
            raise ValueError('Unsupported address')
        ips.append((af,addr))
    if not ips:raise ValueError('Name lookup failed')
    return sorted(ips,key=lambda p:p[0]!=socket.AF_INET)

class PublicConnection(http.client.HTTPSConnection):
    def connect(self):
        # Connect directly to a validated socket address, verify TLS against the original host.
        last=None
        for family,addr in addresses(self.host)[:2]:
            raw=socket.socket(family,socket.SOCK_STREAM)
            try:
                raw.settimeout(self.timeout)
                raw.connect(addr)
                self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
                return
            except OSError as exc:
                raw.close()
                last=exc
        raise last

def read(url):
    url=candidate(url)
    if not url:raise ValueError('Unsupported publication URL')
    original=urlsplit(url).hostname.removeprefix('www.')
    deadline=time.monotonic()+24
    for _ in range(3):
        u=urlsplit(url)
        if not u.hostname or u.hostname.removeprefix('www.')!=original:raise ValueError('Off-site redirect')
        conn=PublicConnection(u.hostname,timeout=7,context=ssl.create_default_context())
        try:
            conn.request('GET',u.path,headers={'Accept':'text/html,application/pdf,application/xhtml+xml',
                         'User-Agent':'Mnemorvus/2.3 personal research reader','Accept-Encoding':'identity','Connection':'close'})
            with conn.getresponse() as r:
                if r.status in (301,302,303,307,308):
                    url=candidate(urljoin(url,r.getheader('Location','')))
                    if not url:raise ValueError('Unsupported redirect')
                    continue
                if r.status!=200:raise ValueError('Publisher HTTP '+str(r.status))
                mime=r.getheader('Content-Type','').partition(';')[0].lower().strip()
                if mime not in ('text/html','application/xhtml+xml','application/pdf') or r.getheader('Content-Encoding','identity')!='identity':
                    raise ValueError('Unsupported document type')
                limit=(12 if mime=='application/pdf' else 4)*1024**2
                data=bytearray()
                while True:
                    if time.monotonic()>deadline:raise TimeoutError()
                    chunk=r.read1(65536)
                    if not chunk:break
                    data.extend(chunk)
                    if len(data)>limit:raise ValueError('Response exceeds size limit')
                if (mime=='application/pdf')!=data.startswith(b'%PDF-'):raise ValueError('Document type mismatch')
                return bytes(data)
        finally:conn.close()
    raise ValueError('Too many redirects')
