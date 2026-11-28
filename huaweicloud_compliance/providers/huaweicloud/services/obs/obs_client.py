from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.obs.obs_service import OBS

obs_client = OBS(Provider.get_global_provider())
