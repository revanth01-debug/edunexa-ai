"""Train a lightweight linear performance model without native ML dependencies."""
import json
import math
import os
import random


FEATURES = ["prev_sem_marks", "attendance", "assignment", "internal", "study_hours"]
OUT = os.path.join(os.path.dirname(__file__), "model.json")


def make_data(n=4000, seed=42):
    r = random.Random(seed)
    rows = []
    for _ in range(n):
        prev = min(100, max(20, r.gauss(65, 14)))
        attendance = min(100, max(40, r.gauss(80, 12)))
        assignment = min(100, max(10, 0.5 * prev + 0.5 * r.gauss(65, 15)))
        internal = min(100, max(10, 0.6 * prev + 0.4 * r.gauss(65, 15)))
        hours = min(12, max(0, r.gammavariate(3, 1.2)))
        final = min(100, max(0, 0.35 * prev + 0.25 * internal + 0.1 * assignment
                      + 0.15 * attendance + 1.8 * hours - 4 + r.gauss(0, 4)))
        rows.append({**dict(zip(FEATURES, [prev, attendance, assignment, internal, hours])), "final": final})
    return rows


def fit_linear(rows):
    width = len(FEATURES) + 1
    matrix = [[0.0] * width for _ in range(width)]
    vector = [0.0] * width
    for row in rows:
        x = [1.0] + [row[f] for f in FEATURES]
        y = row["final"]
        for i in range(width):
            vector[i] += x[i] * y
            for j in range(width):
                matrix[i][j] += x[i] * x[j]

    for i in range(width):
        pivot = max(range(i, width), key=lambda r: abs(matrix[r][i]))
        matrix[i], matrix[pivot] = matrix[pivot], matrix[i]
        vector[i], vector[pivot] = vector[pivot], vector[i]
        scale = matrix[i][i]
        if abs(scale) < 1e-12:
            continue
        for j in range(i, width):
            matrix[i][j] /= scale
        vector[i] /= scale
        for k in range(width):
            if k == i:
                continue
            factor = matrix[k][i]
            for j in range(i, width):
                matrix[k][j] -= factor * matrix[i][j]
            vector[k] -= factor * vector[i]
    return vector


def metrics(rows, coefficients):
    intercept = coefficients[0]
    errors = []
    squared = 0.0
    actual_sum = 0.0
    for row in rows:
        predicted = intercept + sum(coefficients[i + 1] * row[f] for i, f in enumerate(FEATURES))
        predicted = min(100.0, max(0.0, predicted))
        error = predicted - row["final"]
        errors.append(abs(error))
        squared += error * error
        actual_sum += row["final"]
    mean_actual = actual_sum / len(rows)
    total_variance = sum((row["final"] - mean_actual) ** 2 for row in rows)
    mae = sum(errors) / len(errors)
    rmse = math.sqrt(squared / len(rows))
    r2 = 1 - squared / total_variance
    return {"MAE": mae, "RMSE": rmse, "R2": r2}


def main():
    rows = make_data()
    split = int(len(rows) * 0.8)
    coefficients = fit_linear(rows[:split])
    test_metrics = metrics(rows[split:], coefficients)
    importance = dict(zip(FEATURES, [abs(c) for c in coefficients[1:]]))
    total = sum(importance.values()) or 1.0
    importance = {k: v / total for k, v in importance.items()}
    model = {
        "name": "LinearRegression",
        "features": FEATURES,
        "intercept": coefficients[0],
        "coefficients": dict(zip(FEATURES, coefficients[1:])),
        "metrics": {"LinearRegression": test_metrics},
        "importance": importance,
        "data": "synthetic",
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(model, f, indent=2)
    print(json.dumps({"selected": model["name"], "metrics": model["metrics"],
                      "importance": model["importance"]}, indent=2))


if __name__ == "__main__":
    main()
