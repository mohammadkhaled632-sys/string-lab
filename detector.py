"""Explainable URL risk heuristics. No network access, no URL fetching."""
from urllib.parse import urlsplit
import ipaddress,re

def analyze_url(value: str) -> dict:
    if not isinstance(value,str) or len(value)>2048 or not value.strip():
        raise ValueError('Provide a URL of 1–2048 characters')
    value=value.strip()
    if not re.match(r'^https?://',value,re.I):
        raise ValueError('Only http:// or https:// URLs are supported')
    parsed=urlsplit(value)
    host=(parsed.hostname or '').lower().rstrip('.')
    if not host or any(c.isspace() for c in host):
        raise ValueError('Invalid hostname')
    findings=[];score=0
    def flag(points,message):
        nonlocal score
        score+=points;findings.append(message)
    if parsed.scheme.lower()=='http':flag(18,'Unencrypted HTTP scheme')
    if '@' in parsed.netloc:flag(35,'Userinfo @ may obscure actual host')
    try:
        ipaddress.ip_address(host.strip('[]'))
        flag(28,'IP literal instead of domain')
    except ValueError:pass
    if host.startswith('xn--') or '.xn--' in host:flag(25,'Punycode hostname: review lookalikes')
    if len(host)>55:flag(12,'Unusually long hostname')
    if host.count('.')>=4:flag(14,'Many subdomains')
    if host.count('-')>=3:flag(12,'Multiple hyphens')
    if re.search(r'(verify|secure|account|login|update|otp|password)',parsed.path+' '+parsed.query,re.I):flag(12,'Sensitive-action wording in URL path/query')
    if re.search(r'\.(zip|mov|top|click)$',host):flag(10,'TLD sometimes abused in campaigns; not proof of abuse')
    if parsed.port and parsed.port not in (80,443):flag(8,'Nonstandard port')
    score=min(score,100)
    return {'score':score,'level':'high' if score>=55 else 'medium' if score>=25 else 'low','findings':findings or ['No heuristic flags found; safety is not guaranteed'],'host':host}

CASES=[
 {'name':'Ordinary HTTPS training page','url':'https://example.test/help','expected':'low'},
 {'name':'HTTP login request','url':'http://example.test/login/verify','expected':'medium'},
 {'name':'IP-based HTTP login','url':'http://192.0.2.10/account/login','expected':'high'},
 {'name':'Obfuscated userinfo','url':'https://trusted.example.test@evil.example.test/verify','expected':'medium'},
 {'name':'Punycode lookalike flag','url':'https://xn--demo-9ta.example.test/','expected':'medium'},
 {'name':'Suspicious long nested host','url':'http://a.b.c.d.e.f.g.example.test/login','expected':'medium'},
]

def run_lab():
    results=[]
    for case in CASES:
        result=analyze_url(case['url'])
        results.append({'name':case['name'],'expected':case['expected'],'actual':result['level'],'passed':case['expected']==result['level'],'reason':'; '.join(result['findings'])})
    return {'passed':sum(r['passed'] for r in results),'total':len(results),'results':results}
