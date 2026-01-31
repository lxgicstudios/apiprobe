---
name: API Probe CLI
description: Discover and test API endpoints. Endpoint detection, health checks, response validation. Free API exploration tool.
tags: [api, probe, discovery, health-check, testing, cli, debugging]
---

# API Probe CLI

Discover and probe API endpoints.

**Endpoint detection. Health checks. Response validation.**

## Quick Start

```bash
npm install -g apiprobe-cli
```

```bash
# Probe single endpoint
apiprobe https://api.example.com/users

# Discover endpoints
apiprobe discover https://api.example.com

# Health check
apiprobe health https://api.example.com/health
```

## Commands

### Probe Endpoints
```bash
# Basic probe
apiprobe https://api.example.com/users

# With headers
apiprobe https://api.example.com/users -H "Authorization: Bearer token"

# Check response schema
apiprobe https://api.example.com/users --validate schema.json

# Timing analysis
apiprobe https://api.example.com/users --timing
```

### Endpoint Discovery
```bash
# Auto-discover endpoints
apiprobe discover https://api.example.com

# From OpenAPI spec
apiprobe discover --spec openapi.yaml

# From sitemap
apiprobe discover --sitemap https://example.com/sitemap.xml
```

### Health Monitoring
```bash
# Single health check
apiprobe health https://api.example.com/health

# Continuous monitoring
apiprobe health https://api.example.com/health --watch --interval 30

# Multiple endpoints
apiprobe health --config endpoints.yaml
```

## Output

```
Probing https://api.example.com/users

✓ Status: 200 OK
✓ Response Time: 145ms
✓ Content-Type: application/json
✓ Response Size: 2.4 KB

Response Preview:
{
  "users": [...],
  "total": 42
}
```

## When to Use This

- API exploration
- Integration testing
- Service health checks
- Response validation
- Performance testing

---

**Built by [LXGIC Studios](https://lxgicstudios.com)**

🔗 [GitHub](https://github.com/lxgicstudios/apiprobe) · [Twitter](https://x.com/lxgicstudios)
