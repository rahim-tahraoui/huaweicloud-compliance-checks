from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import IAM

iam_client = IAM(Provider.get_global_provider())
