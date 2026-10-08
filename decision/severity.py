class Severity:

    def __init__(self):
        self.thresholds = {
            "low": 0.25,
            "medium": 0.50,
            "high": 0.75
        }

    def calculate(self, priority_score):
        """
        Convert a priority score between 0 and 1
        into a severity level.
        """

        if not 0 <= priority_score <= 1:
            raise ValueError(
                "Priority score must be between 0 and 1."
            )

        if priority_score < self.thresholds["low"]:
            return "Low"

        elif priority_score < self.thresholds["medium"]:
            return "Medium"

        elif priority_score < self.thresholds["high"]:
            return "High"

        else:
            return "Critical"