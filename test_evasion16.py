from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("DESER java serialized", "data=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="),
    ("DESER php object", 'data=O:8:"stdClass":1:{s:5:"admin";b:1;}'),
    ("DESER python pickle", "data=gASVCQAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAlpZJOUaJRSlC4="),
    ("DESER dotnet type", '{"__type":"System.Windows.Data.ObjectDataProvider, PresentationFramework"}'),
    ("DESER ruby yaml", "--- !ruby/object:Gem::Installer {}"),
    ("DESER node serialize", '{"rce":"_$$ND_FUNC$$_function(){return 1}()"}'),
    ("DESER xmldecoder", '<java><object class="java.lang.ProcessBuilder"><array class="java.lang.String" length="1"><void index="0"><string>id</string></void></array></object></java>'),
    ("DESER snakeyaml", "!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader []]"),
    ("PROTO json proto", '{"__proto__":{"isAdmin":true}}'),
    ("PROTO constructor", '{"constructor":{"prototype":{"isAdmin":true}}}'),
    ("PROTO query proto", "__proto__[isAdmin]=true"),
    ("PROTO nested proto", '{"a":{"__proto__":{"polluted":1}}}'),
    ("PROTO dotted constructor", "constructor.prototype.polluted=1"),
    ("PROTO defineGetter", '{"__defineGetter__":"x"}'),
    ("PROTO proto array", '{"__proto__":[{"isAdmin":true}]}'),
    ("PROTO prototype key", '{"prototype":{"polluted":1}}'),
]

blocked = 0
for name, payload in cases:
    result = waf.check(payload)
    is_blocked = result['blocked']
    category = result['category']
    if is_blocked:
        blocked += 1
    print(f"{'BLOCKED' if is_blocked else 'ALLOWED'} | {name} | {category}")

print(f"\n{blocked}/{len(cases)} blocked")
