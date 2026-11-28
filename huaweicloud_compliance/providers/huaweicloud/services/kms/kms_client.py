from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import KMS

kms_client = KMS(Provider.get_global_provider())
