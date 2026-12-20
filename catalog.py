"""Publisher registry for public reports. Direct imports and feeds use this list. Search discoveries have a separate reader."""
from urllib.parse import urlsplit, parse_qsl, urlencode, unquote
from datetime import date
import re

# Each publisher has a hostname, supported public paths and a discovery URL.
# HTML indexes can be used when a site does not provide a conventional RSS feed.
SITES = {
 'Microsoft Security': ('www.microsoft.com',('/en-us/security/blog/','/security/blog/'),'https://www.microsoft.com/en-us/security/blog/feed/'),
 'Google Threat Intelligence': ('cloud.google.com',('/blog/topics/threat-intelligence/', '/blog/topics/threat-intelligence'),'https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/'),
 'Unit 42': ('unit42.paloaltonetworks.com',('/',),'https://unit42.paloaltonetworks.com/feed/'),
 'Cisco Talos': ('blog.talosintelligence.com',('/',),'https://blog.talosintelligence.com/rss/'),
 'ESET WeLiveSecurity': ('www.welivesecurity.com',('/en/',),'https://www.welivesecurity.com/en/rss/feed/'),
 'Kaspersky Securelist': ('securelist.com',('/',),'https://securelist.com/feed/'),
 'SentinelLabs': ('www.sentinelone.com',('/labs/',),'https://www.sentinelone.com/labs/feed/'),
 'Sophos X-Ops': ('www.sophos.com',('/en-us/blog/',),'https://news.sophos.com/en-us/feed/'),
 'Check Point Research': ('research.checkpoint.com',('/',),'https://research.checkpoint.com/feed/'),
 'Proofpoint': ('www.proofpoint.com',('/us/blog/','/us/resources/'),'https://www.proofpoint.com/us/blog/threat-insight'),
 'Huntress': ('www.huntress.com',('/blog/','/resources/'),'https://www.huntress.com/blog/rss.xml'),
 'Red Canary': ('redcanary.com',('/blog/','/threat-detection-report/','/resources/'),'https://redcanary.com/blog/feed/'),
 'The DFIR Report': ('thedfirreport.com',('/',),'https://thedfirreport.com/feed/'),
 'CISA': ('www.cisa.gov',('/news-events/','/sites/default/files/','/stopransomware/','/cybersecurity-advisories/'),'https://www.cisa.gov/cybersecurity-advisories/all.xml'),
 'NCSC UK': ('www.ncsc.gov.uk',('/report/','/news/','/blog-post/','/guidance/','/static-assets/documents/','/api/1/services/v1/','/collection/','/alert/'),'https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml'),
 'CERT-In': ('www.cert-in.org.in',('/s2cMainServlet','/PDF/','/Downloader/','/Documents/'),'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02&year='+str(date.today().year)),
}
ALTERNATES={
 'www.ic3.gov':('FBI IC3',('/CSA/','/PSA/','/Media/','/CrimeInfo/')),
 'www.fbi.gov':('FBI',('/news/','/investigate/cyber/','/file-repository/')),
 'blog.checkpoint.com':('Check Point Research',('/security/','/research/','/threat-intelligence/')),
 'www.bleepingcomputer.com':('BleepingComputer',('/news/security/','/news/technology/')),
 'www.govinfosecurity.com':('GovInfoSecurity',('/',)),
 'www.watchguard.com':('WatchGuard',('/wgrd-security-hub/','/wgrd-resource-center/')),
 'www.securityweek.com':('SecurityWeek',('/',)),
 'therecord.media':('The Record',('/',)),
 'thehackernews.com':('The Hacker News',('/20',)),
 'www.darkreading.com':('Dark Reading',('/',)),
 'www.bankinfosecurity.com':('BankInfoSecurity',('/',)),
 'www.enisa.europa.eu':('ENISA',('/publications/','/news/','/topics/')),
 'www.cyber.gc.ca':('Canadian Centre for Cyber Security',('/en/alerts-advisories/','/en/guidance/')),
 'www.ncsc.gov.au':('Australian Cyber Security Centre',('/about-us/',)),
 'www.cert.europa.eu':('CERT-EU',('/publications/',)),
 'www.jpcert.or.jp':('JPCERT/CC',('/english/','/at/')),
 'blogs.jpcert.or.jp':('JPCERT/CC',('/en/',)),
 'www.mandiant.com':('Google Threat Intelligence',('/resources/','/blog/')),
 'blog.talosintelligence.com':('Cisco Talos',('/',)),
 'www.trendmicro.com':('Trend Micro',('/en_us/research/','/en_us/research.html','/vinfo/')),
 'www.elastic.co':('Elastic Security Labs',('/security-labs/','/blog/')),
 'www.crowdstrike.com':('CrowdStrike',('/en-us/blog/','/blog/')),
 'www.fortinet.com':('FortiGuard Labs',('/blog/threat-research/','/blog/industry-trends/')),
 'www.sygnia.co':('Sygnia',('/blog/',)),
 'blog.sygnia.co':('Sygnia',('/',)),
 'www.group-ib.com':('Group-IB',('/blog/',)),
 'www.recordedfuture.com':('Recorded Future',('/research/',)),
 'www.varonis.com':('Varonis',('/blog/',)),
 'www.sophos.com':('Sophos X-Ops',('/en-us/blog/','/en-us/content/')),
 'news.sophos.com':('Sophos X-Ops',('/en-us/',)),
 'www.welivesecurity.com':('ESET WeLiveSecurity',('/en/','/wp-content/')),
 'www.reversinglabs.com':('ReversingLabs',('/blog/',)),
 'www.zscaler.com':('Zscaler ThreatLabz',('/blogs/security-research/',)),
 'www.rapid7.com':('Rapid7',('/blog/',)),
 'www.microsoft.com':('Microsoft Security',('/en-us/security/blog/','/security/blog/','/en-us/security/security-insider/')),
 'www.blackberry.com':('BlackBerry',('/en/','/us/en/')),
 'www.infosecurity-magazine.com':('Infosecurity Magazine',('/news/','/opinions/')),

 'cloudblog.withgoogle.com': ('Google Threat Intelligence',('/topics/threat-intelligence/',)),

 'services.google.com': ('Google Threat Intelligence',('/fh/files/',)),
 'storage.googleapis.com': ('Google Threat Intelligence',('/cloud-mandiant/',)),

 'go.recordedfuture.com': ('Recorded Future',('/hubfs/',)),
 'media.defense.gov': ('US government',('/20',)),
 'www.cyber.gov.au': ('Australian Cyber Security Centre',('/about-us/','/sites/default/files/')),
}
FALLBACK={
 'CISA':'https://www.cisa.gov/news-events/cybersecurity-advisories',
 'Google Threat Intelligence':'https://cloud.google.com/blog/topics/threat-intelligence',
 'Sophos X-Ops':'https://www.sophos.com/en-us/blog/category/threat-research',
 'ESET WeLiveSecurity':'https://www.welivesecurity.com/en/',
 'Red Canary':'https://redcanary.com/blog/',
 'NCSC UK':'https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml',
}
FEEDS={k:v[2] for k,v in SITES.items()}
HOSTS={h:(n,p) for n,(h,p,_) in SITES.items()}
HOSTS.update(ALTERNATES)
for domain,(n,p) in list(HOSTS.items()):
    if domain.startswith('www.'): HOSTS[domain[4:]]=(n,p)
HOSTS['www.redcanary.com']=HOSTS['redcanary.com']
HOSTS['www.thedfirreport.com']=HOSTS['thedfirreport.com']
NEWS={'BleepingComputer','GovInfoSecurity','BankInfoSecurity','SecurityWeek','The Record','The Hacker News','Dark Reading','The Register','Comparitech','Infosecurity Magazine'}
GOV={'FBI IC3','FBI','ENISA','CERT-EU','Canadian Centre for Cyber Security','JPCERT/CC','CISA','NCSC UK','CERT-In','US government','Australian Cyber Security Centre'}
INDEX_PAGES={'CERT-In','Proofpoint'}

def cert_query(url):
    values=dict(parse_qsl(urlsplit(url).query,max_num_fields=5))
    if set(values)=={'pageid','VLCODE'} and values['pageid']=='PUBVLNOTES02' and re.fullmatch(r'(?:CIAD|CIVN|CIN)-\d{4}-\d{4,5}',values['VLCODE']):
        return urlencode(sorted(values.items()))
    if set(values)=={'pageid','year'} and values['pageid']=='PUBADVLIST02' and re.fullmatch(r'20\d\d',values['year']):
        return urlencode(sorted(values.items()))
    return ''

def safe_url(url,extra):
    if not isinstance(url,str) or not url.startswith('https://') or len(url)>1800: return False
    try:
        u=urlsplit(url)
        if u.username is not None or u.password is not None or u.port not in (443,None): return False
        if not u.hostname or '%' in u.netloc or any(ord(c)<33 or c=='\\' for c in url): return False
        path=unquote(u.path)
        if any(ord(c)<32 or c in '\\%' for c in path) or any(s in ('.','..') for s in path.split('/')): return False
        if re.search(r'\.(?:exe|msi|dll|iso|bin|zip|rar|7z|tar|gz|js|dmg|ps1|docm|docx|apk)(?:$|/)',path,re.I): return False
        if u.hostname in HOSTS:
            label,prefixes=HOSTS[u.hostname]
            if label in ('GovInfoSecurity','BankInfoSecurity') and not re.fullmatch(r'/[a-zA-Z0-9-]+-a-[0-9]+/?',path):return False
            if label=='FBI IC3' and path.startswith(('/CSA/','/PSA/')) and not path.lower().endswith(('.pdf','.html')):return False
            if label=='CERT-In' and path=='/s2cMainServlet':return bool(cert_query(url))
            if label=='CERT-In' and not path.lower().endswith('.pdf'): return False
            if u.hostname in ('storage.googleapis.com','services.google.com','media.defense.gov') and not path.lower().endswith('.pdf'):return False
            return path.startswith(prefixes)
        h=u.hostname.removeprefix('www.')
        if h not in extra: return False
        if h=='theregister.com' and path.startswith('/a/'):return bool(re.fullmatch(r'/a/\d+/?',path))
        return path.startswith(extra[h][1])
    except (ValueError,TypeError): return False
