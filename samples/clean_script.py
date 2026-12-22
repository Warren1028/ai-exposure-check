import os


def greet(name):
    return f'Hello, {name}'


if __name__ == '__main__':
    print(greet(os.environ.get('USER', 'demo')))
