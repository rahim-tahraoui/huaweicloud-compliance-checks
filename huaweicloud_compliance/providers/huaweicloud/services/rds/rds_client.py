from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import RDS

rds_client = RDS(Provider.get_global_provider())
