
"""
Pdql for exporting vulnerabilities fromn MP PT VM
"""

pdql_request = (f'select(Host.IpAddress as ip, Host.hostname as hostname, Host.fqdn as fqdn, Host.OsName as OsName, '
            'Host.OsVersion as OsVersion, Host.@Vulners.VulnerableEntity.Name as Component, '
            'Host.@Vulners.VulnerableEntity.Version as ComponentVersion, Host.@AuditTime as AuditTime, '
            'Host.@Vulners.VulnerableEntity.Path as ComponentPath, Host.@Vulners.DiscoveryTime as DiscovertTime, '
            'Host.@Vulners.Ids.Item as VId, Host.@Vulners.Description as description, '
            'Host.@Vulners.CVSS2BaseScore as CVSS2, Host.@Vulners.CVSS3BaseScore as CVSS3, '
            'Host.@Vulners.SeverityRating as severity, Host.@Vulners.Status as status, '
            'Host.@Vulners.Patch as patch, Host.@Vulners.HowToFix as how_to_fix, Host.@Vulners.IsTrend as trend) | '
            'filter(status in [\"new\", \"inProgress\", \"awaitingFix\", \"stale\", \"overdue\"] AND '
            'severity in [\"critical\", \"high\", \"medium\", \"low\"]) | '
            'calc(Component + \' \' + ComponentVersion  + \' \' + ComponentPath as vulnerable_component) | '
            'calc(OsName + \' \' + OsVersion as os) | select(ip, hostname, fqdn, os, vulnerable_component, '
            'severity, patch, how_to_fix, description, COMPACT(VId) as vuln_id, CVSS3, CVSS2, DiscovertTime, trend, status) | '
            'limit(0)')