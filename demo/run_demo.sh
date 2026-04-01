#!/bin/bash
# ══════════════════════════════════════════════════════════════════════════════
# AutoPatch Live Demo Script
# Spins up the full stack in demo mode and runs a mock scan pipeline.
# ══════════════════════════════════════════════════════════════════════════════

set -e

BOLD='\033[1m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo ""
echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${BLUE}║          AutoPatch — Live Demo                       ║${NC}"
echo -e "${BOLD}${BLUE}║  Agentic CVE & Dependency Remediation Platform       ║${NC}"
echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════════╝${NC}"
echo ""

# Check for Docker
if ! command -v docker &> /dev/null; then
    echo -e "${RED}❌ Docker is required. Install from https://docker.com${NC}"
    exit 1
fi

echo -e "${YELLOW}▶ Starting AutoPatch in demo mode...${NC}"
docker compose -f docker-compose.demo.yml up -d --build

echo -e "${YELLOW}▶ Waiting for services to be ready...${NC}"
for i in {1..30}; do
    if curl -sf http://localhost:8000/health > /dev/null 2>&1; then
        break
    fi
    printf "."
    sleep 2
done
echo ""

echo -e "${GREEN}✅ AutoPatch is running!${NC}"
echo ""
echo -e "  ${BOLD}API:${NC}              http://localhost:8000"
echo -e "  ${BOLD}API Docs (UI):${NC}    http://localhost:8000/docs"
echo -e "  ${BOLD}Demo Dashboard:${NC}   http://localhost:3000"
echo -e "  ${BOLD}Queue Monitor:${NC}    http://localhost:5555"
echo ""
echo -e "${YELLOW}▶ Running demo scan on mock vulnerable repository...${NC}"
echo ""

RESPONSE=$(curl -sf -X POST "http://localhost:8000/demo/scan" \
    -H "Content-Type: application/json" \
    -d '{"repo_url": "https://github.com/demo/vulnerable-app"}' 2>/dev/null || echo '{"error": "API not ready yet"}')

echo -e "${BOLD}Demo Scan Result:${NC}"
echo "$RESPONSE" | python3 -m json.tool 2>/dev/null || echo "$RESPONSE"
echo ""

echo -e "${GREEN}${BOLD}════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}${BOLD}  Demo is ready! Show your audience:${NC}"
echo -e "${GREEN}${BOLD}  1. Open http://localhost:8000/docs${NC}"
echo -e "${GREEN}${BOLD}  2. Try POST /demo/scan${NC}"
echo -e "${GREEN}${BOLD}  3. Open http://localhost:5555 to watch jobs${NC}"
echo -e "${GREEN}${BOLD}════════════════════════════════════════════════════${NC}"
echo ""
echo -e "  Stop demo: ${BOLD}docker compose -f docker-compose.demo.yml down${NC}"
