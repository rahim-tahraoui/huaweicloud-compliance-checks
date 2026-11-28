from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_service import CFW

cfw_client = CFW(Provider.get_global_provider())
