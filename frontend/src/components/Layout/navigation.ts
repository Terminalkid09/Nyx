import {
  Activity,
  AlertTriangle,
  BadgeCheck,
  BookOpen,
  Bug,
  Compass,
  FileInput,
  FileSearch,
  FileText,
  FolderOpen,
  GitBranch,
  GitCompare,
  Globe,
  Key,
  LayoutDashboard,
  Lightbulb,
  Monitor,
  Network as NetworkIcon,
  PauseCircle,
  Play,
  Radio,
  RadioTower,
  Replace,
  ScrollText,
  Search,
  Search as SearchIcon,
  Settings2,
  Shield,
  ShieldCheck,
  Users,
  Webhook,
  Wifi,
  type LucideIcon,
} from 'lucide-react'

export interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  badgeKey: string | null
}

export interface NavGroup {
  name: string
  items: NavItem[]
}

/**
 * Every page an operator can open from the sidebar. Reports, Triage,
 * Compliance and Metrics live together because they are the output of a
 * test, not a setup screen; Scan Jobs sits with the scanners that create it.
 */
/** One-line help used by the command palette and docs; keep it factual. */
export const navDescriptions: Record<string, string> = {
  '/dashboard': 'Posture, active scans and recent evidence',
  '/workbench': 'Shared history for proxy, Repeater, Intruder and browser traffic',
  '/recommendations': 'Next actions derived from confirmed findings',
  '/projects': 'Group engagements, targets and evidence',
  '/organizer': 'Notes and finding organisation',
  '/sitemap': 'Discovered endpoints and application structure',
  '/network': 'Hosts, ports and LAN observations',
  '/sensors': 'Paired passive capture agents and their decoded traffic',
  '/mitm': 'Transparent capture, spoofing and certificate delivery',
  '/remote-interception': 'Authorized beyond-the-LAN interception with WireGuard or OpenWrt',
  '/interceptor': 'Pause, edit, forward or drop HTTP and WebSocket messages',
  '/match-replace': 'Rewrite requests and responses with preview and trace',
  '/websocket': 'WebSocket connection history',
  '/scanner': 'Passive and active findings with evidence',
  '/content-discovery': 'Find hidden paths, files and directories',
  '/automation': 'Scheduled scans, alerts and recurring jobs',
  '/live-audit': 'Continuous checks against an authorised target',
  '/scan-jobs': 'Queue, progress and results of scan pipelines',
  '/comparer': 'Diff two requests or responses',
  '/auto-exploit': 'Turn a confirmed finding into a controlled proof',
  '/verifier': 'Differentially re-test a suspected vulnerability',
  '/ab-test': 'Compare behaviour across identities and sessions',
  '/import': 'Import OpenAPI, Postman or HAR into a session',
  '/attack-path': 'Connect findings into an exploitation path',
  '/ws-messages': 'Inspect individual WebSocket frames',
  '/auth-scan': 'Test authentication and authorisation boundaries',
  '/scan-policies': 'Reusable rules for scan depth and checks',
  '/automations': 'Webhooks and triggered workflows',
  '/inspector': 'Inspect a captured request or response in detail',
  '/search': 'Search across captured traffic and findings',
  '/reporter': 'Generate HTML, JSON and compliance reports',
  '/triage': 'Prioritise and annotate findings',
  '/compliance': 'Map evidence to OWASP, PCI-DSS, GDPR and NIS2',
  '/metrics': 'Coverage and finding trends',
  '/proxy-config': 'Upstream proxy and capture routing',
  '/settings': 'Proxy, stealth and keyboard preferences',
  '/auth': 'Authentication test cases and session handling',
  '/session': 'Session tokens, cookies and re-authentication',
  '/roe': 'Rules of engagement, scope and authorisation',
}

export const navGroups: NavGroup[] = [
  {
    name: 'GENERAL',
    items: [
      { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, badgeKey: null },
      { to: '/workbench', label: 'Workbench', icon: Monitor, badgeKey: null },
      { to: '/recommendations', label: 'Recommendations', icon: Lightbulb, badgeKey: 'recommendations' },
      { to: '/projects', label: 'Projects', icon: FolderOpen, badgeKey: null },
      { to: '/organizer', label: 'Organizer', icon: BookOpen, badgeKey: null },
    ],
  },
  {
    name: 'TRAFFIC',
    items: [
      { to: '/sitemap', label: 'Site Map', icon: Globe, badgeKey: null },
      { to: '/network', label: 'Network', icon: NetworkIcon, badgeKey: null },
      { to: '/sensors', label: 'Sensors', icon: RadioTower, badgeKey: null },
      { to: '/mitm', label: 'MITM', icon: Wifi, badgeKey: null },
      { to: '/remote-interception', label: 'Remote Intercept', icon: Globe, badgeKey: null },
      { to: '/interceptor', label: 'Interceptor', icon: PauseCircle, badgeKey: null },
      { to: '/match-replace', label: 'M&R Rules', icon: Replace, badgeKey: null },
      { to: '/websocket', label: 'WebSockets', icon: Globe, badgeKey: null },
    ],
  },
  {
    name: 'SCANNING & AUTOMATION',
    items: [
      { to: '/scanner', label: 'Findings', icon: Search, badgeKey: null },
      { to: '/content-discovery', label: 'Discovery', icon: Compass, badgeKey: null },
      { to: '/automation', label: 'AutoScan & Alerts', icon: Activity, badgeKey: null },
      { to: '/live-audit', label: 'Live Audit', icon: Radio, badgeKey: null },
      { to: '/scan-jobs', label: 'Scan Jobs', icon: Play, badgeKey: null },
    ],
  },
  {
    name: 'ADVANCED TOOLS',
    items: [
      { to: '/comparer', label: 'Comparer', icon: GitCompare, badgeKey: null },
      { to: '/auto-exploit', label: 'Auto Exploit', icon: Bug, badgeKey: null },
      { to: '/verifier', label: 'Exploit Verifier', icon: BadgeCheck, badgeKey: null },
      { to: '/ab-test', label: 'A/B Test', icon: Users, badgeKey: null },
      { to: '/import', label: 'Import API', icon: FileInput, badgeKey: null },
      { to: '/attack-path', label: 'Attack Path', icon: GitBranch, badgeKey: null },
      { to: '/ws-messages', label: 'WebSocket MSG', icon: Globe, badgeKey: null },
      { to: '/auth-scan', label: 'Auth Scan', icon: Shield, badgeKey: null },
      { to: '/scan-policies', label: 'Scan Policies', icon: FileText, badgeKey: null },
      { to: '/automations', label: 'Automations', icon: Webhook, badgeKey: null },
      { to: '/inspector', label: 'Inspector', icon: SearchIcon, badgeKey: null },
      { to: '/search', label: 'Search', icon: FileSearch, badgeKey: null },
    ],
  },
  {
    name: 'REPORTING',
    items: [
      { to: '/reporter', label: 'Reports', icon: FileText, badgeKey: null },
      { to: '/triage', label: 'Smart Triage', icon: AlertTriangle, badgeKey: null },
      { to: '/compliance', label: 'Compliance', icon: ShieldCheck, badgeKey: null },
      { to: '/metrics', label: 'Metrics', icon: Activity, badgeKey: null },
    ],
  },
  {
    name: 'SETTINGS',
    items: [
      { to: '/proxy-config', label: 'Upstream Proxy', icon: Monitor, badgeKey: null },
      { to: '/settings', label: 'Settings', icon: Settings2, badgeKey: null },
      { to: '/auth', label: 'Authentication', icon: Key, badgeKey: null },
      { to: '/session', label: 'Session Handling', icon: Users, badgeKey: null },
      { to: '/roe', label: 'Rules of Engagement', icon: ScrollText, badgeKey: null },
    ],
  },
]

/** Keep only groups and items whose label contains the query. */
export function filterNavGroups(groups: NavGroup[], query: string): NavGroup[] {
  const needle = query.trim().toLowerCase()
  if (!needle) return groups
  return groups
    .map((group) => ({
      ...group,
      items: group.items.filter((item) => item.label.toLowerCase().includes(needle)),
    }))
    .filter((group) => group.items.length > 0)
}
