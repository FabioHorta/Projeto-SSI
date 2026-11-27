#!/usr/bin/env bash
BASE=${BASE:-http://127.0.0.1:8000}
U="demo_$(date +%s)"
PW="Exemplo-Sintetico-123!"
trunc() { sed -E 's/"access_token":"([^"]{10})[^"]*"/"access_token":"\1..."/'; }
show()  { echo "### $1"; shift; curl -s -i "$@" | trunc; echo; echo; }

show "1. registo ok" -X POST $BASE/auth/register -H "Content-Type: application/json" \
  -d "{\"pseudonym\":\"$U\",\"password\":\"$PW\"}"
show "2. registo repetido (maiúsculas)" -X POST $BASE/auth/register -H "Content-Type: application/json" \
  -d "{\"pseudonym\":\"${U^^}\",\"password\":\"$PW\"}"
show "3. registo 422 (password curta)" -X POST $BASE/auth/register -H "Content-Type: application/json" \
  -d "{\"pseudonym\":\"x_$U\",\"password\":\"curta\"}"
show "4. login ok" -X POST $BASE/auth/login \
  --data-urlencode "username=$U" --data-urlencode "password=$PW"
TOKEN=$(curl -s -X POST $BASE/auth/login --data-urlencode "username=$U" \
  --data-urlencode "password=$PW" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
show "5. login password errada" -X POST $BASE/auth/login \
  --data-urlencode "username=$U" --data-urlencode "password=errada"
show "6. login utilizador inexistente" -X POST $BASE/auth/login \
  --data-urlencode "username=nao_existe_$U" --data-urlencode "password=$PW"
show "7. /me com token" $BASE/auth/me -H "Authorization: Bearer $TOKEN"
show "8. /me sem token" $BASE/auth/me
show "9. /me token inválido" $BASE/auth/me -H "Authorization: Bearer invalido"