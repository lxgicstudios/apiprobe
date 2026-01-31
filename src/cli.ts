#!/usr/bin/env node
/**
 * APIProbe CLI - API security testing
 */

import { probe, probeBatch, formatReport } from './index.js';

function printHelp(): void {
  console.log(`
APIProbe - API security testing and endpoint probing

Usage: apiprobe [options] <url>

Options:
  -h, --help            Show this help message
  -v, --version         Show version
  -j, --json            Output as JSON
  -m, --method <method> HTTP method (default: GET)
  -H, --header <header> Add header (format: "Name: Value")
  -t, --timeout <ms>    Request timeout (default: 30000)
  --no-follow           Don't follow redirects
  --batch <file>        Probe URLs from file (one per line)

Examples:
  apiprobe https://api.example.com
  apiprobe -m POST https://api.example.com/login
  apiprobe -j -H "Authorization: Bearer token" https://api.example.com
  apiprobe --batch urls.txt
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }
  
  if (args.includes('-v') || args.includes('--version')) {
    console.log('apiprobe v1.0.0');
    process.exit(0);
  }
  
  let url = '';
  let method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'OPTIONS' | 'HEAD' = 'GET';
  let jsonOutput = false;
  let timeout = 30000;
  let followRedirects = true;
  const headers: Record<string, string> = {};
  
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    
    if (arg === '-j' || arg === '--json') {
      jsonOutput = true;
    } else if (arg === '-m' || arg === '--method') {
      method = (args[++i] || 'GET').toUpperCase() as any;
    } else if (arg === '-H' || arg === '--header') {
      const header = args[++i];
      if (header) {
        const [name, ...valueParts] = header.split(':');
        headers[name.trim()] = valueParts.join(':').trim();
      }
    } else if (arg === '-t' || arg === '--timeout') {
      timeout = parseInt(args[++i] || '30000', 10);
    } else if (arg === '--no-follow') {
      followRedirects = false;
    } else if (!arg.startsWith('-')) {
      url = arg;
    }
  }
  
  if (!url) {
    console.error('Error: URL is required');
    process.exit(1);
  }
  
  try {
    const result = await probe({
      url,
      method,
      headers,
      timeout,
      followRedirects
    });
    
    const report = formatReport(result, jsonOutput ? 'json' : 'text');
    console.log(report);
    
    // Exit with error if critical vulnerabilities
    const critical = result.vulnerabilities.filter(v => v.severity === 'critical');
    if (critical.length > 0) {
      process.exit(1);
    }
  } catch (error) {
    console.error('Error:', (error as Error).message);
    process.exit(1);
  }
}

main();
