# Portable fixture tools

Render an ACL Compose overlay from a resolved owner version with python3 tools/fixtures/overlay.py --image IMAGE --output PATH. The output references ACL_DATABASE_URL at runtime. The destination must be new.

Unit coverage uses python3 -m unittest discover -s tools/fixtures. No deployment or cloud access is required for these tests.
