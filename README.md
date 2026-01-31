# APIProbe

🔍 API security testing and endpoint probing tool.

## Installation

```bash
npm install -g apiprobe
```

## Usage

### CLI

```bash
# Probe an endpoint
apiprobe https://api.example.com

# Specify HTTP method
apiprobe -m POST https://api.example.com/login

# Add headers
apiprobe -H "Authorization: Bearer token" https://api.example.com

# JSON output
apiprobe --json https://api.example.com

# Custom timeout
apiprobe -t 5000 https://api.example.com
```

### Programmatic

```typescript
import { probe, formatReport } from 'apiprobe';

const result = await probe({
  url: 'https://api.example.com',
  method: 'GET',
  headers: {
    'Authorization': 'Bearer token'
  }
});

console.log(formatReport(result));

// Access security data
console.log(`Security Score: ${result.score}/100`);
console.log(`Vulnerabilities: ${result.vulnerabilities.length}`);
```

## Features

### Security Header Analysis
- Checks for required headers (HSTS, CSP, X-Frame-Options)
- Detects information-leaking headers (Server, X-Powered-By)
- Provides recommendations

### CORS Analysis
- Detects permissive CORS configurations
- Checks for credential leaks
- Validates allowed origins

### Vulnerability Detection
- CORS misconfigurations
- Missing security headers
- Information disclosure

### Security Score
- 0-100 score based on security posture
- Weighted by severity

## Checked Headers

| Header | Required |
|--------|----------|
| Strict-Transport-Security | ✅ |
| Content-Security-Policy | ✅ |
| X-Content-Type-Options | ✅ |
| X-Frame-Options | ✅ |
| Referrer-Policy | ✅ |
| Permissions-Policy | ⚪ |

## CI/CD Integration

```yaml
- name: Check API security
  run: npx apiprobe https://api.example.com
```

## License

MIT © LXGIC Studios
