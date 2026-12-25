window.asimSamples = {
    commit: '828b3d9288baf165d211b9d0518b93369cc24a32',
    schemas: [
        {
            name: 'Authentication', docs: 'https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-authentication',
            fields: [
                ['EventType', 'Mandatory', 'string', 'Enumerated', '', ''],
                ['EventSchema', 'Mandatory', 'string', 'Enumerated', '', ''],
                ['SrcIpAddr', 'Recommended', 'string', 'IP Address', 'device', 'src'],
                ['TargetUsername', 'Optional', 'string', 'Username', 'user', 'target'],
                ['EventSchemaVersion', 'Mandatory', 'string', 'SchemaVersion', '', '']
            ],
            parsers: [
                ['ASimAuthentication', 'union', 'Source agnostic', '0.2.19', '', 'Parsers/ASimAuthentication/Parsers/ASimAuthentication.yaml'],
                ['ASimAuthenticationAADManagedIdentitySignInLogs', 'source', 'Microsoft Entra ID', '0.2.3', 'AADManagedIdentitySignInLogs', 'Parsers/ASimAuthentication/Parsers/ASimAuthenticationAADManagedIdentity.yaml']
            ]
        },
        {
            name: 'Dns', docs: 'https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-dns',
            fields: [
                ['DnsQuery', 'Mandatory', 'string', '', '', ''],
                ['DnsQueryTypeName', 'Recommended', 'string', 'Enumerated', '', ''],
                ['EventType', 'Mandatory', 'string', 'Enumerated', '', ''],
                ['SrcIpAddr', 'Recommended', 'string', 'IP Address', 'device', 'src'],
                ['EventResultDetails', 'Mandatory', 'string', 'Enumerated', '', '']
            ],
            parsers: [
                ['ASimDns', 'union', 'Source agnostic', '0.5.2', '', 'Parsers/ASimDns/Parsers/ASimDns.yaml'],
                ['ASimDnsAzureFirewall', 'source', 'Azure Firewall', '0.4.1', 'AZFWDnsQuery; AzureDiagnostics', 'Parsers/ASimDns/Parsers/ASimDnsAzureFirewall.yaml']
            ]
        },
        {
            name: 'NetworkSession', docs: 'https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network',
            fields: [
                ['SrcIpAddr', 'Recommended', 'string', 'IP address', 'device', 'src'],
                ['DstIpAddr', 'Recommended', 'string', 'IP address', 'device', 'dst'],
                ['DstPortNumber', 'Optional', 'int', '', 'device', 'dst'],
                ['EventCount', 'Mandatory', 'int', '', '', ''],
                ['DvcAction', 'Recommended', 'string', 'Enumerated', 'device', 'dvc']
            ],
            parsers: [
                ['ASimNetworkSession', 'union', 'Source agnostic', '0.7.3', '', 'Parsers/ASimNetworkSession/Parsers/ASimNetworkSession.yaml'],
                ['ASimNetworkSessionAppGateSDP', 'source', 'AppGate SDP', '0.2.0', 'Syslog', 'Parsers/ASimNetworkSession/Parsers/ASimNetworkSessionAppGateSDP.yaml']
            ]
        },
        {
            name: 'ProcessEvent', docs: 'https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-process-event',
            fields: [
                ['ActingProcessId', 'Mandatory', 'string', '', 'process', 'acting'],
                ['ActorUsername', 'Mandatory', 'string', 'Username', 'user', 'actor'],
                ['TargetProcessCommandLine', 'Mandatory', 'string', '', 'process', 'target'],
                ['EventType', 'Mandatory', 'string', 'Enumerated', '', ''],
                ['TargetProcessId', 'Mandatory', 'string', '', 'process', 'target']
            ],
            parsers: [
                ['ASimProcessCreateLinuxSysmon', 'source', 'Sysmon for Linux', '0.2.1', 'Syslog', 'Parsers/ASimProcessEvent/Parsers/ASimProcessCreateLinuxSysmon.yaml'],
                ['ASimProcessCreateMicrosoftSecurityEvents', 'source', 'Security Events', '0.1.1', 'SecurityEvent', 'Parsers/ASimProcessEvent/Parsers/ASimProcessCreateMicrosoftSecurityEvents.yaml']
            ]
        },
        {
            name: 'WebSession', docs: 'https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web',
            fields: [
                ['Url', 'Mandatory', 'string', 'URL', '', ''],
                ['HttpRequestMethod', 'Recommended', 'string', 'Enumerated', '', ''],
                ['EventResult', 'Mandatory', 'string', 'Enumerated', '', ''],
                ['EventSchema', 'Mandatory', 'string', 'Enumerated', '', ''],
                ['EventType', 'Mandatory', 'string', 'Enumerated', '', '']
            ],
            parsers: [
                ['ASimWebSession', 'union', 'Source agnostic', '0.5.7', '', 'Parsers/ASimWebSession/Parsers/ASimWebSession.yaml'],
                ['ASimWebSessionApacheHTTPServer', 'source', 'Apache HTTP Server', '0.1.0', 'ApacheHTTPServer_CL', 'Parsers/ASimWebSession/Parsers/ASimWebSessionApacheHTTPServer.yaml']
            ]
        }
    ]
};
