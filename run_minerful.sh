#!/bin/bash
set -e

MINERFUL_DIR="./MINERful"
LOGS_DIR="./logs"
OUTPUT_DIR="./output/minerful"
SUPPORT_FACTORS=(0.75)

mkdir -p "$OUTPUT_DIR"

run_minerful() {
    local log_file=$1
    local log_name=$2
    local support=$3
    
    echo "=== Запуск MINERful: $log_name (support=$support) ==="
    local output_file="$OUTPUT_DIR/${log_name}_s${support//./}.txt"
    
    # Переходим в папку MINERful, чтобы скрипт нашёл libs.cfg и JAR-файлы
    cd "$MINERFUL_DIR"
    
    # Важные изменения:
    # -iLF   : путь к лог-файлу (вместо старого -i)
    # -iLE   : явное указание формата xes
    # -prune none : ОТКЛЮЧАЕТ автоматическое удаление конфликтующих ограничений 
    #               (по умолчанию MINERful сам убирает противоречия, что мешает вашему анализу)
    # > ../$output_file 2>&1 : сохраняем весь вывод консоли в файл
    
    ./run-MINERful.sh \
        -iLF "../$LOGS_DIR/$log_file" \
        -iLE xes \
        -s "$support" \
        -c 0.0 \
        -prune none \
        -vShush false \
        -vNoFold false \
        -vSort type \
        > "../$output_file" 2>&1
        
    cd - > /dev/null
    echo "✓ Результат сохранён в: $output_file"
}

for log in "Road_Traffic_Fine_Management_Process.xes" "Sepsis_Cases.xes"; do
    if [ ! -f "$LOGS_DIR/$log" ]; then
        echo "Файл $log не найден в $LOGS_DIR, пропускаю..."
        continue
    fi
    log_name="${log%.xes}"
    for support in "${SUPPORT_FACTORS[@]}"; do
        run_minerful "$log" "$log_name" "$support"
    done
done

echo "Все запуски завершены! Результаты в $OUTPUT_DIR"