from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import VPC

vpc_client = VPC(Provider.get_global_provider())
