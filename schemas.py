from typing import Annotated, Dict, Optional

from pydantic import AfterValidator, BaseModel, Field, FiniteFloat

MAX_BATCH_FLOWS = 256
REQUIRED_FEATURES = frozenset({
    "bytes_in", "bytes_out", "packets", "duration",
    "src_port", "dst_port", "protocol",
})

# Keep values within the range used by the float32 inference pipeline.
FeatureValue = Annotated[FiniteFloat, Field(ge=0, le=1e12)]


def validate_features(features: Dict[str, float]) -> Dict[str, float]:
    missing = REQUIRED_FEATURES.difference(features)
    if missing:
        raise ValueError(f"Missing flow features: {', '.join(sorted(missing))}")
    for name, maximum in (("src_port", 65535), ("dst_port", 65535), ("protocol", 255)):
        value = features[name]
        if not value.is_integer() or value > maximum:
            raise ValueError(f"{name} must be an integer between 0 and {maximum}")
    return features


FlowVector = Annotated[Dict[str, FeatureValue], AfterValidator(validate_features)]


class FlowFeatures(BaseModel):
    features: FlowVector


class FlowBatch(BaseModel):
    flows: Annotated[list[FlowVector], Field(min_length=1, max_length=MAX_BATCH_FLOWS)]


class FlowMeta(BaseModel):
    agent_id: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    process: Optional[str] = None
    estimated_counters: bool = False
    timestamp: Optional[FiniteFloat] = None  # epoch seconds


class IngestEvent(BaseModel):
    meta: FlowMeta
    features: FlowVector
