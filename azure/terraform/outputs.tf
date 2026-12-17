output "secret_fingerprint" {
  description = "SHA-256 of the signing secret. ComplyTrain shows the same fingerprint for the producer."
  value       = jsondecode(azurerm_resource_deployment_script_azure_cli.enrollment.outputs).secretFingerprint
}

output "function_app_name" {
  description = "The Function App that runs the connector. Its logs are in the Application Insights resource next to it."
  value       = azurerm_function_app_flex_consumption.connector.name
}
