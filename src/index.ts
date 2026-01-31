/**
 * APIProbe - API security testing and endpoint probing
 * Security-focused tool for testing API endpoints
 */

export interface SecurityHeader {
  name: string;
  value: string | null;
  required: boolean;
  secure: boolean;
  recommendation?: string;
}

export interface ProbeResult {
  url: string;
  method: string;
  status: number;
  statusText: string;
  responseTime: number;
  headers: Record<string, string>;
  securityHeaders: SecurityHeader[];
  cors: CORSInfo;
  vulnerabilities: Vulnerability[];
  score: number;
}

export interface CORSInfo {
  allowOrigin: string | null;
  allowMethods: string | null;
  allowHeaders: string | null;
  allowCredentials: boolean;
  exposeHeaders: string | null;
  maxAge: string | null;
  isPermissive: boolean;
}

export interface Vulnerability {
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  description: string;
  recommendation: string;
}

export interface ProbeOptions {
  url: string;
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'OPTIONS' | 'HEAD';
  headers?: Record<string, string>;
  body?: string;
  timeout?: number;
  followRedirects?: boolean;
  checkCORS?: boolean;
  testInjections?: boolean;
}

export interface BatchProbeOptions {
  urls: string[];
  methods?: string[];
  concurrency?: number;
  timeout?: number;
}

// Security headers to check
const SECURITY_HEADERS = [
  {
    name: 'Strict-Transport-Security',
    required: true,
    description: 'HSTS - Forces HTTPS'
  },
  {
    name: 'Content-Security-Policy',
    required: true,
    description: 'CSP - Prevents XSS'
  },
  {
    name: 'X-Content-Type-Options',
    required: true,
    expectedValue: 'nosniff',
    description: 'Prevents MIME sniffing'
  },
  {
    name: 'X-Frame-Options',
    required: true,
    expectedValues: ['DENY', 'SAMEORIGIN'],
    description: 'Prevents clickjacking'
  },
  {
    name: 'X-XSS-Protection',
    required: false,
    deprecated: true,
    description: 'Legacy XSS filter (deprecated)'
  },
  {
    name: 'Referrer-Policy',
    required: true,
    description: 'Controls referrer info'
  },
  {
    name: 'Permissions-Policy',
    required: false,
    description: 'Controls browser features'
  },
  {
    name: 'Cache-Control',
    required: false,
    description: 'Caching directives'
  }
];

// Headers that leak information
const LEAKY_HEADERS = [
  'Server',
  'X-Powered-By',
  'X-AspNet-Version',
  'X-AspNetMvc-Version'
];

function analyzeSecurityHeaders(headers: Record<string, string>): SecurityHeader[] {
  const results: SecurityHeader[] = [];
  const lowerHeaders = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])
  );
  
  for (const header of SECURITY_HEADERS) {
    const value = lowerHeaders[header.name.toLowerCase()] || null;
    let secure = !!value;
    let recommendation: string | undefined;
    
    if (!value && header.required) {
      recommendation = `Add ${header.name} header`;
      secure = false;
    }
    
    results.push({
      name: header.name,
      value,
      required: header.required,
      secure,
      recommendation
    });
  }
  
  // Check for leaky headers
  for (const leaky of LEAKY_HEADERS) {
    const value = lowerHeaders[leaky.toLowerCase()];
    if (value) {
      results.push({
        name: leaky,
        value,
        required: false,
        secure: false,
        recommendation: `Remove ${leaky} header to prevent information disclosure`
      });
    }
  }
  
  return results;
}

function analyzeCORS(headers: Record<string, string>): CORSInfo {
  const lowerHeaders = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])
  );
  
  const allowOrigin = lowerHeaders['access-control-allow-origin'] || null;
  const allowMethods = lowerHeaders['access-control-allow-methods'] || null;
  const allowHeaders = lowerHeaders['access-control-allow-headers'] || null;
  const allowCredentials = lowerHeaders['access-control-allow-credentials'] === 'true';
  const exposeHeaders = lowerHeaders['access-control-expose-headers'] || null;
  const maxAge = lowerHeaders['access-control-max-age'] || null;
  
  // Check if CORS is overly permissive
  const isPermissive = allowOrigin === '*' || 
    (allowOrigin === '*' && allowCredentials) ||
    (allowMethods?.includes('*'));
  
  return {
    allowOrigin,
    allowMethods,
    allowHeaders,
    allowCredentials,
    exposeHeaders,
    maxAge,
    isPermissive
  };
}

function findVulnerabilities(
  status: number,
  headers: Record<string, string>,
  cors: CORSInfo,
  securityHeaders: SecurityHeader[]
): Vulnerability[] {
  const vulns: Vulnerability[] = [];
  
  // CORS vulnerabilities
  if (cors.allowOrigin === '*' && cors.allowCredentials) {
    vulns.push({
      type: 'CORS Misconfiguration',
      severity: 'critical',
      description: 'CORS allows all origins with credentials',
      recommendation: 'Never use Access-Control-Allow-Origin: * with credentials'
    });
  } else if (cors.allowOrigin === '*') {
    vulns.push({
      type: 'Permissive CORS',
      severity: 'medium',
      description: 'CORS allows all origins',
      recommendation: 'Restrict allowed origins to trusted domains'
    });
  }
  
  // Missing security headers
  const missingRequired = securityHeaders.filter(h => h.required && !h.value);
  if (missingRequired.length > 0) {
    vulns.push({
      type: 'Missing Security Headers',
      severity: 'medium',
      description: `Missing: ${missingRequired.map(h => h.name).join(', ')}`,
      recommendation: 'Add all required security headers'
    });
  }
  
  // Information disclosure
  const leaky = securityHeaders.filter(h => 
    LEAKY_HEADERS.some(l => l.toLowerCase() === h.name.toLowerCase()) && h.value
  );
  if (leaky.length > 0) {
    vulns.push({
      type: 'Information Disclosure',
      severity: 'low',
      description: `Headers revealing server info: ${leaky.map(h => h.name).join(', ')}`,
      recommendation: 'Remove headers that reveal technology stack'
    });
  }
  
  // No HSTS
  if (!securityHeaders.find(h => h.name === 'Strict-Transport-Security')?.value) {
    vulns.push({
      type: 'No HSTS',
      severity: 'medium',
      description: 'Missing HTTP Strict Transport Security header',
      recommendation: 'Add HSTS header with appropriate max-age'
    });
  }
  
  // No CSP
  if (!securityHeaders.find(h => h.name === 'Content-Security-Policy')?.value) {
    vulns.push({
      type: 'No CSP',
      severity: 'medium',
      description: 'Missing Content Security Policy header',
      recommendation: 'Implement a strict Content Security Policy'
    });
  }
  
  return vulns;
}

function calculateScore(securityHeaders: SecurityHeader[], vulnerabilities: Vulnerability[]): number {
  let score = 100;
  
  // Deduct for missing required headers
  const missingRequired = securityHeaders.filter(h => h.required && !h.value);
  score -= missingRequired.length * 10;
  
  // Deduct for vulnerabilities
  for (const vuln of vulnerabilities) {
    switch (vuln.severity) {
      case 'critical': score -= 25; break;
      case 'high': score -= 15; break;
      case 'medium': score -= 10; break;
      case 'low': score -= 5; break;
      case 'info': score -= 1; break;
    }
  }
  
  // Bonus for good headers
  const goodHeaders = securityHeaders.filter(h => h.secure);
  score += Math.min(goodHeaders.length * 2, 10);
  
  return Math.max(0, Math.min(100, score));
}

export async function probe(options: ProbeOptions): Promise<ProbeResult> {
  const { 
    url, 
    method = 'GET', 
    headers = {}, 
    body,
    timeout = 30000,
    followRedirects = true 
  } = options;
  
  const startTime = Date.now();
  
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);
  
  try {
    const response = await fetch(url, {
      method,
      headers: {
        'User-Agent': 'APIProbe/1.0 Security Scanner',
        ...headers
      },
      body: body,
      redirect: followRedirects ? 'follow' : 'manual',
      signal: controller.signal
    });
    
    clearTimeout(timeoutId);
    const responseTime = Date.now() - startTime;
    
    const responseHeaders: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      responseHeaders[key] = value;
    });
    
    const securityHeaders = analyzeSecurityHeaders(responseHeaders);
    const cors = analyzeCORS(responseHeaders);
    const vulnerabilities = findVulnerabilities(response.status, responseHeaders, cors, securityHeaders);
    const score = calculateScore(securityHeaders, vulnerabilities);
    
    return {
      url,
      method,
      status: response.status,
      statusText: response.statusText,
      responseTime,
      headers: responseHeaders,
      securityHeaders,
      cors,
      vulnerabilities,
      score
    };
  } catch (error) {
    clearTimeout(timeoutId);
    throw new Error(`Failed to probe ${url}: ${(error as Error).message}`);
  }
}

export async function probeBatch(options: BatchProbeOptions): Promise<ProbeResult[]> {
  const { urls, methods = ['GET'], concurrency = 5, timeout = 30000 } = options;
  const results: ProbeResult[] = [];
  
  const tasks: ProbeOptions[] = [];
  for (const url of urls) {
    for (const method of methods) {
      tasks.push({ url, method: method as ProbeOptions['method'], timeout });
    }
  }
  
  // Process in batches
  for (let i = 0; i < tasks.length; i += concurrency) {
    const batch = tasks.slice(i, i + concurrency);
    const batchResults = await Promise.allSettled(batch.map(t => probe(t)));
    
    for (const result of batchResults) {
      if (result.status === 'fulfilled') {
        results.push(result.value);
      }
    }
  }
  
  return results;
}

export function formatReport(result: ProbeResult, format: 'text' | 'json' = 'text'): string {
  if (format === 'json') {
    return JSON.stringify(result, null, 2);
  }
  
  const lines: string[] = [];
  lines.push('\n🔍 APIProbe Security Report');
  lines.push('═'.repeat(50));
  lines.push(`📍 URL: ${result.url}`);
  lines.push(`📤 Method: ${result.method}`);
  lines.push(`📊 Status: ${result.status} ${result.statusText}`);
  lines.push(`⏱️  Response Time: ${result.responseTime}ms`);
  lines.push(`🎯 Security Score: ${result.score}/100`);
  lines.push('');
  
  // Security Headers
  lines.push('🔒 SECURITY HEADERS');
  lines.push('─'.repeat(40));
  for (const header of result.securityHeaders) {
    const icon = header.secure ? '✅' : (header.required ? '❌' : '⚠️');
    lines.push(`${icon} ${header.name}: ${header.value || 'MISSING'}`);
    if (header.recommendation) {
      lines.push(`   💡 ${header.recommendation}`);
    }
  }
  lines.push('');
  
  // CORS
  lines.push('🌐 CORS CONFIGURATION');
  lines.push('─'.repeat(40));
  if (result.cors.allowOrigin) {
    const icon = result.cors.isPermissive ? '⚠️' : '✅';
    lines.push(`${icon} Allow-Origin: ${result.cors.allowOrigin}`);
    if (result.cors.allowMethods) lines.push(`   Methods: ${result.cors.allowMethods}`);
    if (result.cors.allowCredentials) lines.push(`   Credentials: ${result.cors.allowCredentials}`);
  } else {
    lines.push('ℹ️  No CORS headers present');
  }
  lines.push('');
  
  // Vulnerabilities
  lines.push('⚠️  VULNERABILITIES');
  lines.push('─'.repeat(40));
  if (result.vulnerabilities.length === 0) {
    lines.push('✅ No vulnerabilities detected!');
  } else {
    const severityIcons = { critical: '🔴', high: '🟠', medium: '🟡', low: '🟢', info: 'ℹ️' };
    for (const vuln of result.vulnerabilities) {
      lines.push(`${severityIcons[vuln.severity]} ${vuln.type}`);
      lines.push(`   ${vuln.description}`);
      lines.push(`   💡 ${vuln.recommendation}`);
    }
  }
  
  lines.push('');
  lines.push('═'.repeat(50));
  return lines.join('\n');
}

export { SECURITY_HEADERS, LEAKY_HEADERS };
