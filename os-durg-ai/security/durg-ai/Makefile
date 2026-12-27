PLUGIN_NAME=		durg-ai
PLUGIN_VERSION=		0.4.2
PLUGIN_COMMENT=		DURG-FW AI assistant: triage, anomaly detection, rule assistant, config audit
PLUGIN_MAINTAINER=	support@durg-fw.com
# llama-server (misc/llama-cpp) for the local backend. Build it CPU-only in
# your ports tree (no Vulkan/CUDA options): FreeBSD has no CUDA, and the
# firewall runs no GPU stack.
PLUGIN_DEPENDS=		llama-cpp
PLUGIN_DEVEL=		yes

.include "../../Mk/plugins.mk"
