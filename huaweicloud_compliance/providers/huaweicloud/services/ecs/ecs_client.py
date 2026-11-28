from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.services.ecs.ecs_service import ECS

ecs_client = ECS(Provider.get_global_provider())
