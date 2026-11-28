from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_service import CBR

cbr_client = CBR(Provider.get_global_provider())
