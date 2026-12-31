// secure-quote-platform on Azure: everything in one resource group.
// Deploy: scripts/azure_up.sh (creates the group, deploys, builds and pushes the image, deploys the app).
// Region = the resource group's location (azure_up.sh takes it as an argument).
targetScope = 'resourceGroup'

@description('Short name used as a prefix for all resources (lowercase letters/digits).')
@minLength(3)
@maxLength(12)
param name string = 'sqp'

param location string = resourceGroup().location

@description('Container image, e.g. <acr>.azurecr.io/secure-quote-platform:<sha>. Empty = infra only (first run).')
param image string = ''

@secure()
@description('Postgres admin password. Stored only in Key Vault.')
param postgresPassword string

@secure()
@description('Comma-separated API keys for X-API-Key. Stored only in Key Vault.')
param apiKeys string

@description('Container App replicas. 0 = scale to zero when idle (cold start on the first request).')
@minValue(0)
@maxValue(10)
param minReplicas int = 1
@minValue(1)
@maxValue(10)
param maxReplicas int = 10

@description('Registry SKU. Basic is enough for one image and managed-identity pull; Standard adds storage and throughput.')
@allowed(['Basic', 'Standard'])
param acrSku string = 'Basic'

@description('PostgreSQL compute size. Small sizes can be out of capacity in a region.')
param pgSku string = 'Standard_B1ms'

@allowed(['Burstable', 'GeneralPurpose'])
param pgTier string = 'Burstable'

var suffix = uniqueString(resourceGroup().id)
var tags = { app: 'secure-quote-platform' }
var deployApp = !empty(image)

// ---------- monitoring ----------
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${name}-logs-${suffix}'
  location: location
  tags: tags
  properties: { sku: { name: 'PerGB2018' }, retentionInDays: 30 }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: '${name}-ai-${suffix}'
  location: location
  kind: 'web'
  tags: tags
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logs.id
    DisableLocalAuth: false
  }
}

// ---------- identity ----------
resource uami 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-id-${suffix}'
  location: location
  tags: tags
}

// ---------- registry ----------
resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: '${name}acr${suffix}'
  location: location
  tags: tags
  sku: { name: acrSku }
  properties: { adminUserEnabled: false }
}

var acrPullRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(acr.id, uami.id, acrPullRole)
  scope: acr
  properties: { principalId: uami.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: acrPullRole }
}

// ---------- network: Container Apps + private Postgres ----------
resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${name}-vnet-${suffix}'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.40.0.0/16'] }
    subnets: [
      {
        name: 'apps'
        properties: {
          addressPrefix: '10.40.0.0/23'
          delegations: [{ name: 'apps', properties: { serviceName: 'Microsoft.App/environments' } }]
        }
      }
      {
        name: 'db'
        properties: {
          addressPrefix: '10.40.2.0/24'
          delegations: [{ name: 'pg', properties: { serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers' } }]
        }
      }
      {
        name: 'pe'
        properties: { addressPrefix: '10.40.3.0/24', privateEndpointNetworkPolicies: 'Enabled' }
      }
    ]
  }
}

resource pgDns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: '${name}${suffix}.private.postgres.database.azure.com'
  location: 'global'
  tags: tags
}

resource pgDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: pgDns
  name: 'vnet'
  location: 'global'
  properties: { registrationEnabled: false, virtualNetwork: { id: vnet.id } }
}

// ---------- PostgreSQL (private access only) ----------
resource pg 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: '${name}-pg-${suffix}'
  location: location
  tags: tags
  sku: { name: pgSku, tier: pgTier }
  properties: {
    version: '17'
    administratorLogin: 'sqpadmin'
    administratorLoginPassword: postgresPassword
    storage: { storageSizeGB: 32, autoGrow: 'Enabled' }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    network: {
      publicNetworkAccess: 'Disabled'
      delegatedSubnetResourceId: vnet.properties.subnets[1].id
      privateDnsZoneArmResourceId: pgDns.id
    }
    highAvailability: { mode: 'Disabled' }
  }
  dependsOn: [pgDnsLink]
}

resource pgDb 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = {
  parent: pg
  name: 'sqp'
  properties: { charset: 'UTF8', collation: 'en_US.utf8' }
}

resource pgTls 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = {
  parent: pg
  name: 'require_secure_transport'
  properties: { value: 'on', source: 'user-override' }
}

// ---------- Azure Managed Redis (TLS only; public endpoint protected by the access key, not on the VNet) ----------
resource redis 'Microsoft.Cache/redisEnterprise@2025-07-01' = {
  name: '${name}-redis-${suffix}'
  location: location
  tags: tags
  sku: { name: 'Balanced_B0' }
  properties: { minimumTlsVersion: '1.2', publicNetworkAccess: 'Enabled' }
}

resource redisDb 'Microsoft.Cache/redisEnterprise/databases@2025-07-01' = {
  parent: redis
  name: 'default'
  properties: {
    clientProtocol: 'Encrypted'
    port: 10000
    clusteringPolicy: 'NoCluster'
    evictionPolicy: 'AllKeysLRU'
    accessKeysAuthentication: 'Enabled'
  }
}

// ---------- Key Vault: all secrets live here ----------
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: '${name}-kv-${suffix}'
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 30
    enablePurgeProtection: true
    // data plane only through the private endpoint; ARM (the deployment) still writes secrets
    publicNetworkAccess: 'Disabled'
    networkAcls: { defaultAction: 'Deny', bypass: 'AzureServices' }
  }
}

resource kvDns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: tags
}

resource kvDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: kvDns
  name: 'vnet'
  location: 'global'
  properties: { registrationEnabled: false, virtualNetwork: { id: vnet.id } }
}

resource kvPe 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: '${name}-kv-pe-${suffix}'
  location: location
  tags: tags
  properties: {
    subnet: { id: vnet.properties.subnets[2].id }
    privateLinkServiceConnections: [
      { name: 'kv', properties: { privateLinkServiceId: kv.id, groupIds: ['vault'] } }
    ]
  }
}

resource kvPeDns 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: kvPe
  name: 'default'
  properties: { privateDnsZoneConfigs: [{ name: 'kv', properties: { privateDnsZoneId: kvDns.id } }] }
}

var kvSecretsUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
resource kvRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, uami.id, kvSecretsUser)
  scope: kv
  properties: { principalId: uami.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: kvSecretsUser }
}

var dbUrl = 'postgresql+psycopg_async://sqpadmin:${uriComponent(postgresPassword)}@${pg.properties.fullyQualifiedDomainName}:5432/sqp?sslmode=require'
var redisUrl = 'rediss://:${redisDb.listKeys().primaryKey}@${redis.properties.hostName}:10000/0'

resource sDb 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'sqp-database-url'
  properties: { value: dbUrl, contentType: 'text/plain', attributes: { enabled: true } }
}
resource sKeys 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'sqp-api-keys'
  properties: { value: apiKeys, contentType: 'text/plain', attributes: { enabled: true } }
}
resource sRedis 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'sqp-redis-url'
  properties: { value: redisUrl, contentType: 'text/plain', attributes: { enabled: true } }
}
resource sAi 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'sqp-appinsights'
  properties: { value: appInsights.properties.ConnectionString, contentType: 'text/plain', attributes: { enabled: true } }
}

// ---------- Container Apps ----------
resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${name}-env-${suffix}'
  location: location
  tags: tags
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: { customerId: logs.properties.customerId, sharedKey: logs.listKeys().primarySharedKey }
    }
    vnetConfiguration: { infrastructureSubnetId: vnet.properties.subnets[0].id, internal: false }
    workloadProfiles: [{ name: 'Consumption', workloadProfileType: 'Consumption' }]
  }
}

resource app 'Microsoft.App/containerApps@2024-03-01' = if (deployApp) {
  name: '${name}-api'
  location: location
  tags: tags
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${uami.id}': {} } }
  properties: {
    environmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: { external: true, targetPort: 8000, transport: 'auto', allowInsecure: false }
      registries: [{ server: acr.properties.loginServer, identity: uami.id }]
      // Key Vault references: Container Apps fetches these with the managed identity.
      secrets: [
        { name: 'db-url', keyVaultUrl: sDb.properties.secretUri, identity: uami.id }
        { name: 'api-keys', keyVaultUrl: sKeys.properties.secretUri, identity: uami.id }
        { name: 'redis-url', keyVaultUrl: sRedis.properties.secretUri, identity: uami.id }
        { name: 'ai-conn', keyVaultUrl: sAi.properties.secretUri, identity: uami.id }
      ]
    }
    template: {
      containers: [
        {
          name: 'api'
          image: image
          resources: { cpu: json('1.0'), memory: '2Gi' }
          env: [
            { name: 'SQP_ENV', value: 'prod' }
            { name: 'PORT', value: '8000' }
            { name: 'WEB_CONCURRENCY', value: '2' }
            { name: 'AZURE_CLIENT_ID', value: uami.properties.clientId }
            { name: 'SQP_DATABASE_URL', secretRef: 'db-url' }
            { name: 'SQP_API_KEYS', secretRef: 'api-keys' }
            { name: 'SQP_REDIS_URL', secretRef: 'redis-url' }
            { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', secretRef: 'ai-conn' }
          ]
          probes: [
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8000 }, periodSeconds: 10 }
            { type: 'Readiness', httpGet: { path: '/readyz', port: 8000 }, periodSeconds: 5 }
          ]
        }
      ]
      scale: {
        minReplicas: minReplicas
        maxReplicas: maxReplicas
        rules: [{ name: 'http', http: { metadata: { concurrentRequests: '50' } } }]
      }
    }
  }
  dependsOn: [acrPull, kvRead, kvPeDns, kvDnsLink]
}

output acrName string = acr.name
output acrLoginServer string = acr.properties.loginServer
output keyVault string = kv.name
output appUrl string = deployApp ? 'https://${app!.properties.configuration.ingress.fqdn}' : ''
output appInsightsName string = appInsights.name
