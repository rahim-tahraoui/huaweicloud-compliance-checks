from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.waf.waf_service import WAF

waf_client = WAF(Provider.get_global_provider())
