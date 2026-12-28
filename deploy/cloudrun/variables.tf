variable "project" {
  description = "The project to install into. One agent per project: the names here are fixed."
  type        = string
}

variable "region" {
  description = "Where to run it, such as europe-west3."
  type        = string
}

variable "network" {
  description = "The VPC network to assess. For a Shared VPC, projects/HOST_PROJECT/global/networks/NAME."
  type        = string
}

variable "subnet" {
  description = "A subnet of it in that region, /26 or larger. For a Shared VPC, projects/HOST_PROJECT/regions/REGION/subnetworks/NAME."
  type        = string
}

variable "token" {
  description = "The registration token. It works once and ends up in the state, where it is spent as soon as the agent is online. Another token here enrolls a new agent in place of this one."
  type        = string
  sensitive   = true
}

variable "agent_image" {
  description = "ARES_AGENT_DIGEST, as scripts/verify-images.sh writes it to .env. Changing it replaces the worker pool; the agent keeps its identity."
  type        = string
  validation {
    condition     = can(regex("^docker\\.io/assailai/ares-agent@sha256:[0-9a-f]{64}$", var.agent_image))
    error_message = "Pass the ARES_AGENT_DIGEST that scripts/verify-images.sh writes to .env: docker.io/assailai/ares-agent@sha256:..."
  }
}

variable "updater_image" {
  description = "ARES_UPDATER_DIGEST, from the same run. Leave it out if images may only change through your own pipeline."
  type        = string
  default     = null
  validation {
    condition     = var.updater_image == null || can(regex("^docker\\.io/assailai/ares-updater@sha256:[0-9a-f]{64}$", var.updater_image))
    error_message = "Pass the ARES_UPDATER_DIGEST that scripts/verify-images.sh writes to .env: docker.io/assailai/ares-updater@sha256:..."
  }
}

variable "settings" {
  description = "Any of the agent's settings from the README, such as { ARES_NETWORKS = \"10.20.0.0/16,10.30.0.0/16\" }."
  type        = map(string)
  default     = {}
}
