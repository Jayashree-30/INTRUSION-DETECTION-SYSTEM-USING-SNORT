.PHONY: up down attack test validate demo reset logs
up:       ; docker compose up --build -d && echo "Dashboard: http://localhost:5000"
down:     ; docker compose down -v
attack:   ; docker compose exec attacker /simulate.sh victim
logs:     ; docker compose exec ids tail -f /var/log/snort/alert
reset:    ; docker compose down -v && docker compose up --build -d
validate: ; snort -T -c config/snort.conf
test:     ; python3 -m pytest -q tests
demo:     ; cd dashboard && python3 app.py --demo
