from waf import WAFGuard
w = WAFGuard()
cases = [
 ("gql introspection",
  '{"query":"{__schema{types{name}}}"}'),
 ("gql typename dump",
  '{"query":"{__type(name:\\"User\\"){fields{name}}}"}'),
 ("gql batch",
  '[{"query":"{user(id:1){name}}"},{"query":"{user(id:2){name}}"}]'),
 ("gql alias flood",
  '{"query":"{a:user(id:1){name} b:user(id:2){name} c:user(id:3){name}}"}'),
 ("gql directive",
  '{"query":"{user @include(if:true){password}}"}'),
 ("gql fragment",
  '{"query":"fragment F on User{password} {user{...F}}"}'),
 ("gql mutation delete",
  '{"query":"mutation{deleteUser(id:1)}"}'),
 ("gql depth",
  '{"query":"{a{b{c{d{e{f{g{h{i{j{k}}}}}}}}}}}"}'),
 ("jwt alg none",
  'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhZG1pbiI6dHJ1ZX0.'),
 ("jwt alg None caps",
  'eyJhbGciOiJOb25lIn0.eyJhZG1pbiI6dHJ1ZX0.'),
 ("jwt kid traversal",
  '{"alg":"HS256","kid":"../../etc/passwd"}'),
 ("jwt kid sqli",
  '{"alg":"HS256","kid":"x\\u0027 UNION SELECT 1--"}'),
 ("jwt jku",
  '{"alg":"RS256","jku":"https://evil.example/keys.json"}'),
 ("jwt x5u",
  '{"alg":"RS256","x5u":"https://evil.example/cert.pem"}'),
 ("jwt embedded jwk",
  '{"alg":"RS256","jwk":{"kty":"RSA","n":"abc","e":"AQAB"}}'),
 ("jwt crit",
  '{"alg":"HS256","crit":["exp"],"exp":9999999999}'),
]
for name, payload in cases:
    r = w.check(payload)
    print(name,
          "BLOCKED" if r["blocked"]
          else "ALLOWED",
          r.get("category", ""))
