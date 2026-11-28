from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.cbh.cbh_service import CBH

cbh_client = CBH(Provider.get_global_provider())
