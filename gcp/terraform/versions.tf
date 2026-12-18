terraform {
  # 1.11 brings write-only arguments, which keep the enrollment token out of the Terraform state.
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    # A module states the range it is tested with; the root module's lock file pins the exact build.
    google = {
      source  = "hashicorp/google"
      version = ">= 8.12.0, < 9.0.0"
    }
    # Reads the install step's record, so a refused enrollment fails the apply with ComplyTrain's reason.
    http = {
      source  = "hashicorp/http"
      version = ">= 3.6.3, < 4.0.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.9.1, < 4.0.0"
    }
    # Waits for the apply's role grants to come into effect before the install step runs.
    time = {
      source  = "hashicorp/time"
      version = ">= 0.14.2, < 1.0.0"
    }
  }
}
