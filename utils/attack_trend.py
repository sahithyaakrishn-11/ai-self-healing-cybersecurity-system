attack_history = []

def update_attack_trend(current_attacks, window=20):

    attack_history.append(current_attacks)

    if len(attack_history) > window:
        attack_history.pop(0)

    return attack_history