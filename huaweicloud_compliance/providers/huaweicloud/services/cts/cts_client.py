from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.cts.cts_service import CTS

cts_client = CTS(Provider.get_global_provider())
