from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_service import ELB

elb_client = ELB(Provider.get_global_provider())
