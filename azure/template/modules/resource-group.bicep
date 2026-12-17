// The resource group in the host subscription that holds the connector's resources.

targetScope = 'subscription'

param name string
param location string

resource group 'Microsoft.Resources/resourceGroups@2024-11-01' = {
  name: name
  location: location
}
