terraform {
  # 1.11 brings write-only arguments, which keep the enrollment token out of the Terraform state.
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    # A module states the range it is tested with; the root module's lock file pins the exact build.
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.75.0, < 7.0.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.9.1, < 4.0.0"
    }
  }
}
