from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.evs.evs_service import EVS

evs_client = EVS(Provider.get_global_provider())
